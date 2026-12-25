use std::cell::Cell;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlparser::ast::{
    AccessExpr, AlterTableOperation, ArrayElemTypeDef, ConnectByKind, Cte, DataType, Distinct,
    DollarQuotedString, EnumMember, Expr, ExprWithAlias, Function, FunctionArg, FunctionArgExpr,
    FunctionArgumentClause, FunctionArguments, GroupByExpr, Ident, InTarget, Join, JoinConstraint,
    JoinOperator, JsonPath, JsonPathElem, LimitClause, NamedWindowExpr, ObjectName, ObjectNamePart,
    OrderBy, OrderByExpr, OrderByKind, PipeOperator, PivotValueSource, Query, Select, SelectItem,
    SelectItemQualifiedWildcardKind, SetExpr, ShowStatementFilter, ShowStatementFilterPosition,
    SqlOption, Statement, StructField, Subscript, TableFactor, TableSample, TableSampleKind,
    TableVersion, TableWithJoins, TopQuantity, Value as SqlValue, WildcardAdditionalOptions,
    WindowFrameBound, WindowSpec, WindowType, XmlTableColumnOption,
};
use sqlparser::dialect::{
    ClickHouseDialect, Dialect, DuckDbDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect,
};
use sqlparser::parser::Parser;

use crate::error::{QdxError, Result};
use crate::model::BrowseRequest;
use crate::profile::{ConnectionProfile, DriverKind, EnvironmentTag};

/// Default row cap for MCP `run_query`.
pub const MCP_DEFAULT_MAX_ROWS: usize = 100;
/// Hard ceiling on row count for MCP `run_query`.
pub const MCP_HARD_MAX_ROWS: usize = 1_000;
/// Hard ceiling on row count for MCP `sample_rows`.
pub const MCP_SAMPLE_HARD_MAX_ROWS: usize = 50;
/// Default query timeout in milliseconds (10 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
/// Default row cap for interactive CLI / GUI queries.
pub const DEFAULT_MAX_ROWS: usize = 1_000;
/// Hard ceiling on statements per query under a readonly policy. `timeout_ms` bounds each
/// statement individually, so an unbounded batch would outlive the policy timeout.
pub const MAX_READONLY_STATEMENTS: usize = 10;
/// Hard ceiling on the size of SQL text handed to the recursive descent parser. Bounds the
/// parsing work (and the AST drop) before any policy check runs.
pub const MAX_SQL_INPUT_BYTES: usize = 128 * 1024;
/// Hard ceiling on `(`/`[` nesting accepted before parsing, counted outside string literals
/// and comments. The readonly walker's own depth limit only applies after the parse.
pub const MAX_SQL_PAREN_DEPTH: usize = 64;
/// Hard ceiling on operator tokens outside string literals and comments: every symbol operator
/// (`+ - * / % ^ = < > | & # ~ ? @ !` and the two-character `|| <> != <= >= ::`) and every
/// operator keyword (`AND OR NOT LIKE ILIKE IN IS BETWEEN SIMILAR ISNULL NOTNULL OVERLAPS
/// COLLATE AT TIME ZONE UNION INTERSECT EXCEPT CASE CAST RLIKE REGEXP XOR DIV MOD`). A flat
/// chain (`1+1+1+...`, `'a' COLLATE "C" COLLATE "C"...`, `SELECT 1 UNION SELECT 1 ...`,
/// `'a' RLIKE 'b' RLIKE 'b' ...`) opens no bracket, yet the parser builds a left-leaning tree
/// one level per operator, so the chain is bounded before parsing.
pub const MAX_SQL_OPERATOR_TOKENS: usize = 128;
/// Hard ceiling on the size of a MongoDB command handed to the JSON parser, matching the SQL
/// cap: the parse, the policy walk, and the cloned pipeline all scale with the document.
pub const MAX_MONGO_INPUT_BYTES: usize = MAX_SQL_INPUT_BYTES;

/// Hard ceiling on the size of a Redis command batch handed to the command parser, matching the
/// SQL cap: the parse and the argument lists it builds all scale with the text.
pub const MAX_REDIS_INPUT_BYTES: usize = MAX_SQL_INPUT_BYTES;

/// Hard ceiling on nesting depth accepted by the readonly SQL walker. Every descent into a
/// subquery, set operation, table factor, or expression increments the depth, so adversarially
/// nested SQL is rejected outright instead of overflowing the stack. Read-write policies
/// enforce the same bound (without the readonly rules) before rendering a parsed statement.
const MAX_READONLY_WALK_DEPTH: u32 = 64;

/// The only functions a readonly statement may call. Matched against the final, lowercased,
/// unquoted name segment, so `pg_catalog.pg_sleep` and `"PG_Sleep"` resolve to `pg_sleep`.
/// The call itself must be unqualified or qualified through `pg_catalog` only (see
/// [`ensure_function_allowed`]): any other qualifier names a user-defined function.
///
/// Every other function is refused: builtins that mutate server/session state, cancel or signal
/// backends, promote a standby, reset statistics, write server files, or make outbound requests
/// (`pg_promote`, `pg_checkpoint`, `pg_signal_backend`, `pg_stat_reset*`, `*_to_xmlschema`,
/// `pg_advisory_*`, `lo_*`, ...), every extension function (`http_get`, `pg_prewarm`, ...),
/// and every user-defined function. The READ ONLY transaction that wraps execution blocks
/// table writes, not the non-transactional side effects of a call, so an allow-list is the only
/// safe default. Kept strictly sorted and free of duplicates so the table stays reviewable.
///
/// The SQL-standard niladic keywords (`current_date`, `current_time`, `current_timestamp`,
/// `localtime`, `localtimestamp`) are listed because the parser models them as zero-argument
/// functions, exactly like `current_user` or `session_user`.
const ALLOWED_READONLY_FUNCTIONS: &[&str] = &[
    "abs",
    "age",
    "array_agg",
    "array_length",
    "array_position",
    "array_remove",
    "array_to_string",
    "ascii",
    "avg",
    "bit_and",
    "bit_length",
    "bit_or",
    "bool_and",
    "bool_or",
    "btrim",
    "cardinality",
    "ceil",
    "ceiling",
    "char_length",
    "character_length",
    "chr",
    "coalesce",
    "concat",
    "concat_ws",
    "corr",
    "count",
    "covar_pop",
    "covar_samp",
    "current_catalog",
    "current_database",
    "current_date",
    "current_schema",
    "current_schemas",
    "current_time",
    "current_timestamp",
    "current_user",
    "date_bin",
    "date_part",
    "date_trunc",
    "decode",
    "dense_rank",
    "div",
    "encode",
    "every",
    "exp",
    "extract",
    "first_value",
    "floor",
    "format",
    "generate_series",
    "generate_subscripts",
    "greatest",
    "initcap",
    "isfinite",
    "json_agg",
    "json_array_elements",
    "json_array_elements_text",
    "json_array_length",
    "json_build_array",
    "json_build_object",
    "json_each",
    "json_each_text",
    "json_extract_path",
    "json_extract_path_text",
    "json_object_agg",
    "json_object_keys",
    "json_typeof",
    "jsonb_agg",
    "jsonb_array_elements",
    "jsonb_array_elements_text",
    "jsonb_array_length",
    "jsonb_build_array",
    "jsonb_build_object",
    "jsonb_each",
    "jsonb_each_text",
    "jsonb_extract_path",
    "jsonb_extract_path_text",
    "jsonb_object_agg",
    "jsonb_object_keys",
    "jsonb_path_exists",
    "jsonb_path_match",
    "jsonb_path_query",
    "jsonb_path_query_array",
    "jsonb_path_query_first",
    "jsonb_pretty",
    "jsonb_strip_nulls",
    "jsonb_typeof",
    "lag",
    "last_value",
    "lead",
    "least",
    "left",
    "length",
    "ln",
    "localtime",
    "localtimestamp",
    "log",
    "log10",
    "lower",
    "lpad",
    "ltrim",
    "make_date",
    "make_interval",
    "make_time",
    "make_timestamp",
    "make_timestamptz",
    "max",
    "md5",
    "min",
    "mod",
    "now",
    "nth_value",
    "ntile",
    "nullif",
    "num_nonnulls",
    "num_nulls",
    "octet_length",
    "overlay",
    "percent_rank",
    "percentile_cont",
    "percentile_disc",
    "pg_column_size",
    "pg_database_size",
    "pg_encoding_to_char",
    "pg_get_constraintdef",
    "pg_get_expr",
    "pg_get_indexdef",
    "pg_get_viewdef",
    "pg_indexes_size",
    "pg_is_in_recovery",
    "pg_relation_size",
    "pg_size_pretty",
    "pg_table_is_visible",
    "pg_table_size",
    "pg_total_relation_size",
    "pg_typeof",
    "pi",
    "position",
    "power",
    "quote_ident",
    "quote_literal",
    "quote_nullable",
    "radians",
    "rank",
    "regexp_count",
    "regexp_instr",
    "regexp_like",
    "regexp_match",
    "regexp_matches",
    "regexp_replace",
    "regexp_split_to_array",
    "regexp_split_to_table",
    "regexp_substr",
    "repeat",
    "replace",
    "reverse",
    "right",
    "round",
    "row_number",
    "row_to_json",
    "rpad",
    "rtrim",
    "session_user",
    "sha256",
    "sign",
    "split_part",
    "sqrt",
    "starts_with",
    "stddev",
    "stddev_pop",
    "stddev_samp",
    "string_agg",
    "string_to_array",
    "string_to_table",
    "strpos",
    "substr",
    "substring",
    "sum",
    "timezone",
    "to_char",
    "to_date",
    "to_hex",
    "to_json",
    "to_jsonb",
    "to_number",
    "to_timestamp",
    "translate",
    "trim",
    "trunc",
    "unnest",
    "upper",
    "user",
    "var_pop",
    "var_samp",
    "variance",
    "version",
    "width_bucket",
];

/// The only functions a readonly SQLite statement may call, matched against the final,
/// lowercased, unquoted name segment like the PostgreSQL table above. The call itself must be
/// unqualified (see [`ensure_function_allowed`]): in SQLite a qualified name never reaches a
/// builtin, and `evil.load_extension(...)` must be refused as readily as `load_extension(...)`.
///
/// Included: the core scalar, string, math, date/time, aggregate, window and JSON functions
/// that only compute over their arguments, plus `changes()` and `sqlite_version()`, which read
/// a little state of the connection itself. Deliberately excluded, besides every extension
/// and application-defined function:
///
/// - `load_extension` and `fts3_tokenizer`: they load native code into the process;
/// - `readfile`, `writefile` and `edit`: they read or overwrite host files;
/// - `randomblob`: an argument-sized allocation with no bound but the argument;
/// - `sqlite_compileoption_get`, `sqlite_compileoption_used` and `sqlite_source_id`: build
///   details of the engine.
///
/// Kept strictly sorted and free of duplicates so the table stays reviewable.
const ALLOWED_SQLITE_READONLY_FUNCTIONS: &[&str] = &[
    "abs",
    "acos",
    "acosh",
    "asin",
    "asinh",
    "atan",
    "atan2",
    "atanh",
    "avg",
    "cast",
    "ceil",
    "ceiling",
    "changes",
    "char",
    "coalesce",
    "concat",
    "concat_ws",
    "cos",
    "cosh",
    "count",
    "current_date",
    "current_time",
    "current_timestamp",
    "date",
    "datetime",
    "degrees",
    "dense_rank",
    "exp",
    "first_value",
    "floor",
    "format",
    "glob",
    "group_concat",
    "hex",
    "ifnull",
    "iif",
    "instr",
    "json",
    "json_array",
    "json_array_length",
    "json_each",
    "json_error_position",
    "json_extract",
    "json_group_array",
    "json_group_object",
    "json_insert",
    "json_object",
    "json_patch",
    "json_quote",
    "json_remove",
    "json_replace",
    "json_set",
    "json_tree",
    "json_type",
    "json_valid",
    "julianday",
    "lag",
    "last_value",
    "lead",
    "length",
    "like",
    "likelihood",
    "likely",
    "ln",
    "log",
    "log10",
    "log2",
    "lower",
    "ltrim",
    "max",
    "min",
    "mod",
    "nth_value",
    "ntile",
    "nullif",
    "octet_length",
    "percent_rank",
    "pi",
    "pow",
    "power",
    "printf",
    "quote",
    "radians",
    "rank",
    "replace",
    "round",
    "row_number",
    "rtrim",
    "sign",
    "sin",
    "sinh",
    "soundex",
    "sqlite_version",
    "sqrt",
    "strftime",
    "string_agg",
    "substr",
    "substring",
    "sum",
    "tan",
    "tanh",
    "time",
    "timediff",
    "total",
    "trim",
    "trunc",
    "typeof",
    "unhex",
    "unicode",
    "unixepoch",
    "unlikely",
    "upper",
    "zeroblob",
];

/// The only functions a readonly ClickHouse statement may call. A table function in `FROM`
/// is judged by the same list, because the parser reads `FROM s3('…')` as a call. Listed are
/// calls that compute over their arguments (math, strings, dates, arrays, maps, tuples,
/// aggregates and windows, type conversions, JSON, hashing and encoding), plus `version`,
/// `currentDatabase`, `currentUser` and `timezone`, which report a little state of the
/// session itself. The call must be unqualified (see [`ensure_function_allowed`]).
///
/// Every other function is refused, so that none of these slips through:
///
/// - the functions named in [`CLICKHOUSE_FORBIDDEN_FUNCTIONS`], which reach beyond the query;
/// - `dictGet*`: a dictionary is whatever its source says, possibly another server;
/// - `sleep`, `sleepEachRow` and `throwIf`: they stall or fail a statement on purpose;
/// - `arrayReduce`: it invokes an aggregate function chosen by name while the query runs;
/// - `format`, `generateRandom`, `zeros` and `numbers`, which nothing here needs;
/// - `rand*`, `random*`, `generateUUIDv4`: results that differ from run to run.
///
/// Kept strictly sorted and free of duplicates so the table stays reviewable.
const ALLOWED_CLICKHOUSE_READONLY_FUNCTIONS: &[&str] = &[
    "abs",
    "acos",
    "acosh",
    "age",
    "any",
    "anyif",
    "anylast",
    "anylastif",
    "anylastornull",
    "anyornull",
    "appendtrailingcharifabsent",
    "argmax",
    "argmin",
    "argminif",
    "array",
    "arrayall",
    "arrayavg",
    "arraycompact",
    "arrayconcat",
    "arraycumsum",
    "arraycumsumnonnegative",
    "arraydifference",
    "arraydistinct",
    "arraydot",
    "arrayelement",
    "arrayenumerate",
    "arrayenumerateuniq",
    "arrayexists",
    "arrayfill",
    "arrayfirst",
    "arrayfirstindex",
    "arrayflatten",
    "arrayfold",
    "arrayjoin",
    "arraylast",
    "arraylastindex",
    "arraymap",
    "arraymax",
    "arraymin",
    "arraypopback",
    "arraypopfront",
    "arrayprint",
    "arrayproduct",
    "arraypushback",
    "arraypushfront",
    "arrayrange",
    "arrayresize",
    "arrayreverse",
    "arrayreversesort",
    "arrayslice",
    "arraysort",
    "arraysplit",
    "arraystringconcat",
    "arraysum",
    "arrayuniq",
    "arrayzip",
    "avg",
    "avgarray",
    "avgif",
    "avgornull",
    "avgweighted",
    "base64decode",
    "base64encode",
    "bin",
    "bitand",
    "bitcount",
    "bithammingdistance",
    "bitnot",
    "bitor",
    "bitrotateleft",
    "bitrotateright",
    "bitshiftleft",
    "bitshiftright",
    "bittest",
    "bittestall",
    "bittestany",
    "bitxor",
    "cast",
    "cbrt",
    "ceil",
    "ceiling",
    "cityhash64",
    "coalesce",
    "concat",
    "concatwithseparator",
    "corr",
    "cos",
    "cosh",
    "cot",
    "count",
    "countarray",
    "countequal",
    "countif",
    "countmatches",
    "countsubstrings",
    "covarpop",
    "covarsamp",
    "cume_dist",
    "currentdatabase",
    "currentuser",
    "dateadd",
    "datediff",
    "datename",
    "datesub",
    "datetrunc",
    "dayofmonth",
    "dayofweek",
    "dayofyear",
    "decodeurlcomponent",
    "degrees",
    "dense_rank",
    "divide",
    "domain",
    "domainwithoutwww",
    "empty",
    "endswith",
    "entropy",
    "equals",
    "exp",
    "extract",
    "extractall",
    "extracturlparameter",
    "extracturlparameternames",
    "first_value",
    "firstornull",
    "floor",
    "formatdatetime",
    "fragment",
    "frommodifiedjulianday",
    "greater",
    "greaterequals",
    "grouparray",
    "grouparrayif",
    "groupbitand",
    "groupbitor",
    "groupbitxor",
    "groupuniqarray",
    "has",
    "hasall",
    "hasany",
    "hassubstr",
    "hex",
    "hmac_md5",
    "hmac_sha1",
    "hmac_sha256",
    "hmac_sha512",
    "hour",
    "if",
    "ifnull",
    "ignore",
    "ilike",
    "indexof",
    "inthash32",
    "inthash64",
    "ipv4cidrtorange",
    "ipv4numtostring",
    "ipv4stringtonum",
    "ipv6cidrtorange",
    "ipv6numtostring",
    "ipv6stringtonum",
    "isfinite",
    "isinfinite",
    "isipaddressinrange",
    "isnan",
    "isnotnull",
    "isnull",
    "isvalidjson",
    "isvalidutf8",
    "jsonextract",
    "jsonextractarrayraw",
    "jsonextractbool",
    "jsonextractfloat",
    "jsonextractint",
    "jsonextractkey",
    "jsonextractkeys",
    "jsonextractkeysandvalues",
    "jsonextractraw",
    "jsonextractstring",
    "jsonextractstringraw",
    "jsonextractuint",
    "jsonhas",
    "jsonlength",
    "jsontype",
    "jsonvalue",
    "kurtpop",
    "kurtsamp",
    "lag",
    "laginframe",
    "last_value",
    "lastornull",
    "lead",
    "leadinframe",
    "least",
    "leftpad",
    "leftpadutf8",
    "length",
    "lengthutf8",
    "less",
    "lessequals",
    "like",
    "ln",
    "log",
    "log10",
    "log1p",
    "log2",
    "lower",
    "lowerutf8",
    "makedate",
    "makedate32",
    "makedatetime",
    "makedatetime64",
    "map",
    "mapadd",
    "mapapply",
    "mapconcat",
    "mapcontains",
    "mapfilter",
    "mapkeys",
    "mapupdate",
    "mapvalues",
    "match",
    "materialize",
    "max",
    "max2",
    "maxarray",
    "maxif",
    "maxmap",
    "maxordefault",
    "maxornull",
    "md5",
    "median",
    "min",
    "min2",
    "minarray",
    "minif",
    "minmap",
    "minordefault",
    "minornull",
    "minute",
    "modulo",
    "monthname",
    "multiif",
    "multiply",
    "negate",
    "normalizedqueryhash",
    "notempty",
    "notequals",
    "notlike",
    "now",
    "nth_value",
    "ntile",
    "nullif",
    "path",
    "pathfull",
    "percent_rank",
    "pi",
    "plus",
    "position",
    "positioncaseinsensitive",
    "positioncaseinsensitiveutf8",
    "positionutf8",
    "pow",
    "power",
    "protocol",
    "quantile",
    "quantiledeterministic",
    "quantileexact",
    "quantileexacthigh",
    "quantileexactinclusive",
    "quantileexactlow",
    "quantiletdigest",
    "quantiletdigestweighted",
    "quantiletiming",
    "quantiletimingweighted",
    "querystring",
    "querystringandfragment",
    "radians",
    "rank",
    "regexpquotemeta",
    "replaceall",
    "replaceone",
    "replaceregexpall",
    "replaceregexpone",
    "reverse",
    "reverseutf8",
    "rightpad",
    "rightpadutf8",
    "round",
    "roundbankers",
    "rounddown",
    "row_number",
    "runningdifference",
    "second",
    "sequencecount",
    "sequencematch",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sign",
    "simplelinearregression",
    "siphash128",
    "siphash64",
    "skewpop",
    "skewsamp",
    "splitbychar",
    "splitbyregexp",
    "splitbystring",
    "sqrt",
    "startswith",
    "stddevpop",
    "stddevsamp",
    "stringjaccardindex",
    "substr",
    "substring",
    "sum",
    "sumarray",
    "sumcount",
    "sumif",
    "summap",
    "sumordefault",
    "sumornull",
    "tan",
    "tanh",
    "timeslot",
    "timezone",
    "timezoneof",
    "timezones",
    "tobool",
    "todate",
    "todate32",
    "todatetime",
    "todatetime64",
    "today",
    "todecimal128",
    "todecimal256",
    "todecimal32",
    "todecimal64",
    "tofixedstring",
    "tofloat32",
    "tofloat64",
    "tohour",
    "toint128",
    "toint16",
    "toint256",
    "toint32",
    "toint64",
    "toint8",
    "toisoweek",
    "toisoyear",
    "tomicrosecond",
    "tomillisecond",
    "tomodifiedjulianday",
    "tomonth",
    "topk",
    "topkweighted",
    "toquarter",
    "tosecond",
    "tostartofday",
    "tostartoffifteenminutes",
    "tostartoffiveminutes",
    "tostartofhour",
    "tostartofinterval",
    "tostartofisoyear",
    "tostartofminute",
    "tostartofmonth",
    "tostartofquarter",
    "tostartofsecond",
    "tostartoftenminutes",
    "tostartofweek",
    "tostartofyear",
    "tostring",
    "tostringcuttozero",
    "totime",
    "totypename",
    "touint128",
    "touint16",
    "touint256",
    "touint32",
    "touint64",
    "touint8",
    "tounixtimestamp",
    "touuid",
    "tovalidutf8",
    "toweek",
    "toyear",
    "toyearweek",
    "transform",
    "translate",
    "translateutf8",
    "trim",
    "trimboth",
    "trimleft",
    "trimright",
    "trunc",
    "tuple",
    "tupleelement",
    "unbin",
    "unhex",
    "uniq",
    "uniqcombined",
    "uniqcombined64",
    "uniqcombined64if",
    "uniqcombinedif",
    "uniqexact",
    "uniqexactif",
    "uniqhll12",
    "uniqif",
    "untuple",
    "upper",
    "upperutf8",
    "urlhash",
    "urlpathhierarchy",
    "varpop",
    "varsamp",
    "version",
    "yesterday",
];

/// ClickHouse functions that reach outside the query and are refused under *every* policy,
/// readonly or not: they read files or URLs on the server (`file`, `url`, `s3`, `gcs`,
/// `hdfs`, `azureBlobStorage`, `manifest`, ...), connect to other servers (`remote`,
/// `cluster`, `jdbc`, `odbc`, `mysql`, `postgresql`, `mongodb`, `redis`, `sqlite`, the queue
/// and log engines), run programs (`executable`), resolve dictionaries (`dictionary`) or
/// invent the rows they return (`input`, `generateRandom`). Each is a way to make the server
/// talk to a host the caller names or run code the caller controls, which write access to
/// tables does not imply. Matched ASCII-case-insensitively on the final name segment, quoted
/// or bare, so `FROM s3Cluster(…)`, `SELECT file(…)` and `` `url`(…) `` are all refused.
/// Kept strictly sorted and free of duplicates.
const CLICKHOUSE_FORBIDDEN_FUNCTIONS: &[&str] = &[
    "azureblobstorage",
    "azureblobstoragecluster",
    "azurequeue",
    "cluster",
    "clusterallreplicas",
    "delta",
    "deltacluster",
    "dictionary",
    "executable",
    "executablecluster",
    "executablepool",
    "file",
    "filecluster",
    "fuzzjson",
    "fuzzquery",
    "gcs",
    "generaterandom",
    "generaterandomstructure",
    "hdfs",
    "hdfscluster",
    "hudi",
    "iceberg",
    "icebergcluster",
    "input",
    "jdbc",
    "jdbcpool",
    "kafka",
    "kafkabytes",
    "manifest",
    "manifestjson",
    "meilisearch",
    "mongodb",
    "mysql",
    "nats",
    "odbc",
    "paimon",
    "postgresql",
    "pulsar",
    "rabbitmq",
    "redis",
    "remote",
    "remotesecure",
    "s3",
    "s3cluster",
    "s3queue",
    "sqlite",
    "timeseries",
    "url",
    "urlcluster",
];

/// The only functions a readonly MySQL or MariaDB statement may call. Listed are calls that
/// compute over their arguments (math, strings, dates, aggregates and windows, control flow,
/// casts, JSON, hashing and encoding, addresses and geometry) and `version`, `database`,
/// `current_user`, `user`, `connection_id` and `row_count`, which report a little state of the
/// session itself. The call must be unqualified (see [`ensure_function_allowed`]): MySQL
/// resolves a builtin only under its bare name, so any qualifier names a stored function.
///
/// Every other function is refused, so that none of these slips through:
///
/// - `load_file`, which reads a file on the server, and `sleep` and `benchmark`, which stall
///   a statement on purpose;
/// - `get_lock`, `release_lock`, `release_all_locks`, `is_free_lock` and `is_used_lock`,
///   which take and hold named locks other sessions wait for;
/// - `master_pos_wait`, `source_pos_wait` and `wait_for_executed_gtid_set`, which block on
///   replication;
/// - `name_const` and `last_insert_id`, which change session state;
/// - `repeat` and `space`, argument-sized allocations with no bound but the argument;
/// - `rand`, `uuid` and their kin, whose results differ from run to run;
/// - every stored function and every user-defined function (`sys_eval`, `sys_exec`, ...),
///   which run whatever their body says.
///
/// A READ ONLY transaction blocks table writes, not the side effects of a call, so an
/// allow-list is the only safe default. Only names that are builtins of MySQL 8.0 and of
/// MariaDB are listed: where a listed name were not a builtin, the server would resolve it to
/// a stored function of the connected database.
///
/// Kept strictly sorted and free of duplicates so the table stays reviewable.
const ALLOWED_MYSQL_READONLY_FUNCTIONS: &[&str] = &[
    "abs",
    "acos",
    "adddate",
    "addtime",
    "ascii",
    "asin",
    "atan",
    "atan2",
    "avg",
    "bin",
    "bit_and",
    "bit_count",
    "bit_length",
    "bit_or",
    "bit_xor",
    "cast",
    "ceil",
    "ceiling",
    "char",
    "char_length",
    "character_length",
    "charset",
    "coalesce",
    "coercibility",
    "collation",
    "concat",
    "concat_ws",
    "connection_id",
    "conv",
    "convert",
    "convert_tz",
    "cos",
    "cot",
    "count",
    "crc32",
    "cume_dist",
    "curdate",
    "current_date",
    "current_time",
    "current_timestamp",
    "current_user",
    "curtime",
    "database",
    "date",
    "date_add",
    "date_format",
    "date_sub",
    "datediff",
    "day",
    "dayname",
    "dayofmonth",
    "dayofweek",
    "dayofyear",
    "degrees",
    "dense_rank",
    "elt",
    "exp",
    "extract",
    "field",
    "find_in_set",
    "first_value",
    "floor",
    "format",
    "from_base64",
    "from_days",
    "from_unixtime",
    "get_format",
    "greatest",
    "group_concat",
    "hex",
    "hour",
    "if",
    "ifnull",
    "inet6_aton",
    "inet6_ntoa",
    "inet_aton",
    "inet_ntoa",
    "instr",
    "is_ipv4",
    "is_ipv4_compat",
    "is_ipv4_mapped",
    "is_ipv6",
    "isnull",
    "json_array",
    "json_array_append",
    "json_array_insert",
    "json_arrayagg",
    "json_contains",
    "json_contains_path",
    "json_depth",
    "json_extract",
    "json_insert",
    "json_keys",
    "json_length",
    "json_merge_patch",
    "json_object",
    "json_objectagg",
    "json_quote",
    "json_remove",
    "json_replace",
    "json_search",
    "json_set",
    "json_table",
    "json_type",
    "json_unquote",
    "json_valid",
    "lag",
    "last_day",
    "last_value",
    "lead",
    "least",
    "left",
    "length",
    "ln",
    "localtime",
    "localtimestamp",
    "locate",
    "log",
    "log10",
    "log2",
    "lower",
    "lpad",
    "ltrim",
    "makedate",
    "maketime",
    "max",
    "md5",
    "microsecond",
    "mid",
    "min",
    "minute",
    "mod",
    "month",
    "monthname",
    "now",
    "nth_value",
    "ntile",
    "nullif",
    "oct",
    "octet_length",
    "ord",
    "percent_rank",
    "period_add",
    "period_diff",
    "pi",
    "position",
    "pow",
    "power",
    "quarter",
    "quote",
    "radians",
    "rank",
    "regexp_instr",
    "regexp_like",
    "regexp_replace",
    "regexp_substr",
    "reverse",
    "right",
    "round",
    "row_count",
    "row_number",
    "rpad",
    "rtrim",
    "schema",
    "sec_to_time",
    "second",
    "session_user",
    "sha",
    "sha1",
    "sha2",
    "sign",
    "sin",
    "soundex",
    "sqrt",
    "st_area",
    "st_asbinary",
    "st_astext",
    "st_aswkb",
    "st_aswkt",
    "st_centroid",
    "st_contains",
    "st_convexhull",
    "st_crosses",
    "st_difference",
    "st_dimension",
    "st_disjoint",
    "st_distance",
    "st_endpoint",
    "st_envelope",
    "st_equals",
    "st_exteriorring",
    "st_geometryfromtext",
    "st_geometryn",
    "st_geometrytype",
    "st_geomfromtext",
    "st_interiorringn",
    "st_intersection",
    "st_intersects",
    "st_isclosed",
    "st_isempty",
    "st_issimple",
    "st_isvalid",
    "st_length",
    "st_numgeometries",
    "st_numinteriorrings",
    "st_numpoints",
    "st_overlaps",
    "st_pointfromtext",
    "st_pointn",
    "st_polyfromtext",
    "st_srid",
    "st_startpoint",
    "st_symdifference",
    "st_touches",
    "st_union",
    "st_within",
    "st_x",
    "st_y",
    "std",
    "stddev",
    "stddev_pop",
    "stddev_samp",
    "str_to_date",
    "strcmp",
    "subdate",
    "substr",
    "substring",
    "substring_index",
    "subtime",
    "sum",
    "sysdate",
    "system_user",
    "tan",
    "time",
    "time_format",
    "time_to_sec",
    "timediff",
    "timestamp",
    "timestampadd",
    "timestampdiff",
    "to_base64",
    "to_days",
    "to_seconds",
    "trim",
    "unhex",
    "unix_timestamp",
    "upper",
    "user",
    "utc_date",
    "utc_time",
    "utc_timestamp",
    "var_pop",
    "var_samp",
    "variance",
    "version",
    "week",
    "weekday",
    "weekofyear",
    "year",
    "yearweek",
];

/// The only functions a readonly DuckDB statement may call. A table function in `FROM` is
/// judged by the same list, because the parser reads `FROM read_csv('…')` as a call. Listed
/// are calls that compute over their arguments (math, strings, dates, aggregates and windows,
/// lists, structs and maps, JSON, casts, hashing and encoding), `version`, `pragma_version`,
/// `current_database`, `current_schema` and `current_schemas`, which report a little state of
/// the session itself, and the seven `duckdb_*()` catalog functions the driver itself reads
/// the database's structure with, which only describe the objects of the connected database.
/// The call must be unqualified (see [`ensure_function_allowed`]): a qualified name is a
/// macro of that schema, whatever allow-listed leaf it ends in.
///
/// Every other function is refused, so that none of these slips through:
///
/// - the functions that read or write outside the database: `read_csv`, `read_csv_auto`,
///   `read_parquet`, `read_json`, `read_json_auto`, `read_ndjson`, `read_ndjson_auto`,
///   `read_text`, `read_blob`, `read_xlsx`, `glob`, `sniff_csv`, `parquet_metadata`,
///   `parquet_schema`, `parquet_file_metadata`, `iceberg_scan` and `delta_scan`;
/// - the functions that reach another server or file: `sqlite_scan`, `sqlite_attach`,
///   `postgres_scan`, `postgres_attach`, `mysql_scan`, `http_get` and their kin;
/// - `query` and `query_table`, which run SQL out of a string, and `getvariable`;
/// - `current_setting`, `duckdb_settings`, `duckdb_extensions`, `duckdb_secrets` and
///   `which_secret`, which report the configuration or the secrets of the process;
/// - `list_aggregate` and its aliases, which invoke an aggregate chosen by name while the
///   query runs;
/// - `nextval` and `currval`, which move a sequence;
/// - `repeat` and `space`, argument-sized allocations with no bound but the argument;
/// - `random`, `uuid`, `gen_random_uuid` and `setseed`, whose results differ from run to run.
///
/// The statements that move the boundaries of the connection (`COPY`, `ATTACH`, `DETACH`,
/// `EXPORT DATABASE`, `IMPORT DATABASE`, `INSTALL`, `LOAD`, `PRAGMA`, `SET`, `CHECKPOINT`,
/// `CALL`, ...) are refused by the statement rules, not by this list: a readonly statement is
/// a query, `DESCRIBE` or `SHOW TABLES`, and nothing else.
///
/// Kept strictly sorted and free of duplicates so the table stays reviewable.
const ALLOWED_DUCKDB_READONLY_FUNCTIONS: &[&str] = &[
    "abs", "acos", "acosh", "any_value", "approx_count_distinct", "approx_quantile", "arg_max",
    "arg_min", "array_agg", "array_contains", "array_length", "array_position",
    "array_reverse_sort", "array_sort", "ascii", "asin", "asinh", "atan", "atan2", "atanh", "avg",
    "bit_and", "bit_count", "bit_length", "bit_or", "bit_xor", "blake3", "bool_and", "bool_or",
    "btrim", "cardinality", "cast", "cbrt", "ceil", "ceiling", "char_length", "character_length",
    "chr", "coalesce", "concat", "concat_ws", "contains", "corr", "cos", "cosh", "cot", "count",
    "count_if", "covar_pop", "covar_samp", "cume_dist", "current_database", "current_date",
    "current_schema", "current_schemas", "current_time", "current_timestamp",
    "damerau_levenshtein", "date_add", "date_diff", "date_part", "date_sub", "date_trunc", "day",
    "dayname", "dayofmonth", "dayofweek", "dayofyear", "dense_rank", "divide", "duckdb_columns",
    "duckdb_constraints", "duckdb_databases", "duckdb_indexes", "duckdb_schemas", "duckdb_tables",
    "duckdb_views", "ends_with", "epoch", "epoch_ms", "epoch_ns", "epoch_us", "even", "every",
    "exp", "factorial", "first", "first_value", "flatten", "floor", "format", "from_base64",
    "from_binary", "from_hex", "gamma", "gcd", "generate_series", "geomean",
    "get_current_timestamp", "greatest", "grouping", "hamming", "hash", "hex", "hour", "if",
    "ifnull", "iif", "initcap", "instr", "isfinite", "isinf", "isnan", "isodow", "isoyear",
    "jaccard", "json", "json_array", "json_array_length", "json_contains", "json_extract",
    "json_extract_path", "json_extract_path_text", "json_extract_string", "json_group_array",
    "json_group_object", "json_keys", "json_merge_patch", "json_object", "json_type", "json_valid",
    "lag", "last", "last_day", "last_value", "lcm", "lead", "least", "left", "len", "length",
    "levenshtein", "list_append", "list_concat", "list_contains", "list_distinct", "list_element",
    "list_extract", "list_filter", "list_has", "list_intersect", "list_position", "list_prepend",
    "list_reduce", "list_reverse", "list_reverse_sort", "list_sort", "list_transform",
    "list_unique", "list_value", "list_zip", "ln", "log", "log10", "log2", "lower", "lpad",
    "ltrim", "mad", "make_date", "make_time", "make_timestamp", "make_timestamptz", "map",
    "map_concat", "map_entries", "map_extract", "map_extract_value", "map_from_entries",
    "map_keys", "map_values", "max", "md5", "median", "microsecond", "millennium", "millisecond",
    "min", "minute", "mod", "mode", "month", "monthname", "named_struct", "now", "nth_value",
    "ntile", "nullif", "octet_length", "percent_rank", "pi", "position", "pow", "power",
    "pragma_version", "printf", "product", "quantile_cont", "quantile_disc", "quarter", "radians",
    "range", "rank", "regexp_extract", "regexp_extract_all", "regexp_full_match", "regexp_matches",
    "regexp_replace", "regexp_split_to_array", "reverse", "right", "round", "row", "row_number",
    "rpad", "rtrim", "second", "sha256", "sign", "signbit", "sin", "sinh", "skewness",
    "split_part", "sqrt", "starts_with", "stddev", "stddev_pop", "stddev_samp", "str_split",
    "str_split_regex", "strftime", "string_agg", "string_split", "string_to_array", "strpos",
    "strptime", "struct_concat", "struct_extract", "struct_insert", "struct_pack", "substr",
    "substring", "substring_index", "sum", "tan", "tanh", "time_bucket", "to_base64", "to_binary",
    "to_hex", "to_json", "to_timestamp", "today", "transaction_timestamp", "trim", "trunc",
    "try_cast", "typeof", "unhex", "unicode", "unnest", "upper", "var_pop", "var_samp", "variance",
    "version", "week", "weekday", "weekofyear", "xor", "year",
];

/// How the pre-parse scanner reads the text of a dialect. It must agree with the dialect's
/// own tokenizer on where literals and quoted names end, or a quote inside one of them could
/// hide code from the bounds that run before parsing (see [`scan_sql_code`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SqlLexicon {
    /// `$tag$...$tag$` dollar-quoted strings exist; elsewhere a `$` is an ordinary byte of a
    /// name, as in SQLite, where `$name` is a parameter.
    dollar_quoted_strings: bool,
    /// `` `name` `` quotes an identifier, with a doubled backtick inside it.
    backtick_identifiers: bool,
    /// `[name]` quotes an identifier, closed by the first `]`.
    bracket_identifiers: bool,
    /// Keyword operators of the dialect, counted by [`count_sql_operator_tokens_in`] because each
    /// one nests the expression tree a level deeper.
    keyword_operators: &'static [&'static str],
    /// The engine that would run the text, for the refusals of what two lexers could read
    /// differently.
    reader: &'static str,
    /// `#` comments out the rest of the line, as in MySQL and MariaDB.
    hash_comments: bool,
    /// `--` opens a comment only when a whitespace follows it, as in MySQL and MariaDB, where
    /// `--1` is two minus signs.
    dash_dash_needs_space: bool,
    /// Why a backslash inside a string literal is refused outright under this dialect, when
    /// it is: the engine and the SQL parser would not read it alike, so the parser would not
    /// be checking the statement that runs. `None` where both take it at face value.
    string_backslash_refusal: Option<&'static str>,
}

/// The dialect a statement is parsed, checked and rendered for: one per SQL driver. Every
/// rule that differs between dialects hangs off this enum, so adding a dialect is adding a
/// variant and its rules without touching a caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlDialect {
    Postgres,
    Sqlite,
    ClickHouse,
    /// MySQL and MariaDB, which share one grammar and one way of reading literals.
    Mysql,
    DuckDb,
}

impl SqlDialect {
    /// The dialect `driver` speaks. A driver that is not SQL gets an error instead of being
    /// read with somebody else's grammar.
    fn for_driver(driver: DriverKind) -> Result<Self> {
        match driver {
            DriverKind::Postgres => Ok(Self::Postgres),
            DriverKind::Sqlite => Ok(Self::Sqlite),
            DriverKind::ClickHouse => Ok(Self::ClickHouse),
            DriverKind::Mysql | DriverKind::MariaDb => Ok(Self::Mysql),
            DriverKind::DuckDb => Ok(Self::DuckDb),
            other => Err(QdxError::UnsupportedDriver(format!(
                "{other} is not a SQL driver"
            ))),
        }
    }

    /// The grammar `sql` is parsed with, and its rendering is parsed back with.
    fn parser(self) -> Box<dyn Dialect> {
        match self {
            Self::Postgres => Box::new(PostgreSqlDialect {}),
            Self::Sqlite => Box::new(SQLiteDialect {}),
            Self::ClickHouse => Box::new(ClickHouseDialect {}),
            Self::Mysql => Box::new(MySqlDialect {}),
            Self::DuckDb => Box::new(DuckDbDialect {}),
        }
    }

    /// The only functions a readonly statement may call under this dialect.
    fn allowed_functions(self) -> &'static [&'static str] {
        match self {
            Self::Postgres => ALLOWED_READONLY_FUNCTIONS,
            Self::Sqlite => ALLOWED_SQLITE_READONLY_FUNCTIONS,
            Self::ClickHouse => ALLOWED_CLICKHOUSE_READONLY_FUNCTIONS,
            Self::Mysql => ALLOWED_MYSQL_READONLY_FUNCTIONS,
            Self::DuckDb => ALLOWED_DUCKDB_READONLY_FUNCTIONS,
        }
    }

    fn lexicon(self) -> SqlLexicon {
        match self {
            Self::Postgres => SqlLexicon {
                dollar_quoted_strings: true,
                backtick_identifiers: false,
                bracket_identifiers: false,
                keyword_operators: SQL_KEYWORD_OPERATORS,
                reader: "PostgreSQL (standard_conforming_strings = on)",
                hash_comments: false,
                dash_dash_needs_space: false,
                string_backslash_refusal: None,
            },
            // SQLite has no dollar-quoted strings, quotes names with `"`, `` ` `` and `[]`, and
            // has `GLOB` and `MATCH` for operators besides the ones listed above.
            Self::Sqlite => SqlLexicon {
                dollar_quoted_strings: false,
                backtick_identifiers: true,
                bracket_identifiers: true,
                keyword_operators: SQLITE_KEYWORD_OPERATORS,
                reader: "SQLite",
                hash_comments: false,
                dash_dash_needs_space: false,
                string_backslash_refusal: None,
            },
            // ClickHouse quotes names with `"` and `` ` ``; `[` opens an array, not a name,
            // and it has no dollar-quoted strings (`$` may occur inside a name).
            Self::ClickHouse => SqlLexicon {
                dollar_quoted_strings: false,
                backtick_identifiers: true,
                bracket_identifiers: false,
                keyword_operators: SQL_KEYWORD_OPERATORS,
                reader: "ClickHouse",
                hash_comments: false,
                dash_dash_needs_space: false,
                string_backslash_refusal: None,
            },
            // MySQL and MariaDB quote names with backticks only, comment with `#` as well as
            // `-- `, and escape with a backslash inside a string unless `NO_BACKSLASH_ESCAPES`
            // is set.
            Self::Mysql => SqlLexicon {
                dollar_quoted_strings: false,
                backtick_identifiers: true,
                bracket_identifiers: false,
                keyword_operators: MYSQL_KEYWORD_OPERATORS,
                reader: "MySQL or MariaDB",
                hash_comments: true,
                dash_dash_needs_space: true,
                string_backslash_refusal: Some(
                    "MySQL and MariaDB read it as an escape only while NO_BACKSLASH_ESCAPES is \
                     off, so its meaning depends on a server setting qdx cannot see; write the \
                     character with CHAR(92) or CONCAT() instead",
                ),
            },
            // DuckDB quotes names with `"` and comments with `--` and `/* */`; its `[` opens a
            // list, it has no dollar-quoted strings, and it reads a backslash inside a string
            // as an escape, which its parser here does not. The parser also reads a backtick
            // as a quote (DuckDB itself refuses one), so the scanner reads it the same way, lest
            // the two disagree on where a name ends and code begins.
            Self::DuckDb => SqlLexicon {
                dollar_quoted_strings: false,
                backtick_identifiers: true,
                bracket_identifiers: false,
                keyword_operators: SQL_KEYWORD_OPERATORS,
                reader: "DuckDB",
                hash_comments: false,
                dash_dash_needs_space: false,
                string_backslash_refusal: Some(
                    "DuckDB reads it as an escape sequence while the SQL parser does not, so the \
                     parser would not be checking the statement DuckDB runs; write the character \
                     with chr(92) instead",
                ),
            },
        }
    }

    /// Whether `0x1F` is an integer literal here. It is in SQLite, where the parser reads it
    /// as the blob `X'1F'` instead and would render it as one: a statement that silently
    /// compares against a blob instead of the number must not go through, so such text is
    /// refused for this dialect (see [`find_hex_integer_literal`]).
    fn hex_integers_are_numbers(self) -> bool {
        matches!(self, Self::Sqlite)
    }

    /// The statements other than a plain query that only read under this dialect. PostgreSQL
    /// answers `SHOW` and `EXPLAIN TABLE` without changing anything; SQLite has no such
    /// statements (`SHOW` is not SQLite syntax at all), so a query is all it may run.
    fn reads_outside_a_query(self, stmt: &Statement) -> bool {
        match self {
            Self::Postgres => matches!(
                stmt,
                Statement::ExplainTable { .. }
                    | Statement::ShowVariable { .. }
                    | Statement::ShowVariables { .. }
                    | Statement::ShowTables { .. }
                    | Statement::ShowColumns { .. }
            ),
            Self::Sqlite => false,
            // DuckDB answers `SHOW TABLES` and `DESCRIBE table` (an `EXPLAIN TABLE` with a
            // describe alias) without changing anything. Its other `SHOW` forms (`SHOW
            // database`, `SHOW ALL`, ...) are not read as verified: the grammar may not read
            // them the way DuckDB runs them.
            Self::DuckDb => matches!(
                stmt,
                Statement::ExplainTable { .. } | Statement::ShowTables { .. }
            ),
            // ClickHouse answers `SHOW` and `DESCRIBE TABLE` (which the grammar reads as an
            // `EXPLAIN TABLE` with a describe alias) without changing anything.
            Self::ClickHouse => matches!(
                stmt,
                Statement::ExplainTable { .. }
                    | Statement::ShowVariable { .. }
                    | Statement::ShowVariables { .. }
                    | Statement::ShowTables { .. }
                    | Statement::ShowColumns { .. }
                    | Statement::ShowCreate { .. }
            ),
            // MySQL and MariaDB answer `SHOW TABLES` / `SHOW COLUMNS` / `SHOW VARIABLES` /
            // `SHOW CREATE`, and `DESCRIBE t` (an `EXPLAIN TABLE` with a describe alias),
            // without changing anything, as they do the few bare `SHOW` forms of
            // [`is_plain_show_variable`]. The other `SHOW` forms are left out on purpose:
            // `SHOW PROCESSLIST` lists what every other session is running, and the log and
            // replication forms describe the server rather than its data. A `WHERE` filter
            // these carry is judged like any expression of a query (see
            // [`ensure_show_expressions_safe`]).
            Self::Mysql => {
                matches!(
                    stmt,
                    Statement::ExplainTable { .. }
                        | Statement::ShowTables { .. }
                        | Statement::ShowColumns { .. }
                        | Statement::ShowVariables { .. }
                        | Statement::ShowCreate { .. }
                ) || is_plain_show_variable(stmt)
            }
        }
    }

    /// Whether a schema-qualified function call can still be a builtin: PostgreSQL resolves
    /// every builtin in `pg_catalog`, so `pg_catalog.count` is `count`. SQLite resolves no
    /// qualified call at all, so every qualifier names something else.
    fn allows_catalog_qualifier(self) -> bool {
        matches!(self, Self::Postgres)
    }

    /// Keywords that mark text the parser could not read as destructive, with the
    /// statement label reported for each.
    fn destructive_fallback_keywords(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Postgres => &[
                ("DROP ", "DROP"),
                ("TRUNCATE ", "TRUNCATE"),
                ("COPY ", "COPY"),
                ("GRANT ", "GRANT"),
                ("REVOKE ", "REVOKE"),
            ],
            // `ATTACH` / `DETACH` move the boundaries of what the connection can reach.
            // (`VACUUM ... INTO` is read in [`classify_sql_fallback_for`]: a schema name may
            // stand between the two words.)
            Self::Sqlite => &[
                ("DROP ", "DROP"),
                ("ATTACH ", "ATTACH"),
                ("DETACH ", "DETACH"),
            ],
            // `ATTACH` and `DETACH` move the boundaries of what the connection can reach,
            // `COPY` and `EXPORT` / `IMPORT DATABASE` move data through files, and a
            // `CHECKPOINT` rewrites the database file.
            Self::DuckDb => &[
                ("DROP ", "DROP"),
                ("TRUNCATE ", "TRUNCATE"),
                ("COPY ", "COPY"),
                ("ATTACH ", "ATTACH"),
                ("DETACH ", "DETACH"),
                ("EXPORT ", "EXPORT"),
                ("IMPORT ", "IMPORT"),
                ("CHECKPOINT ", "CHECKPOINT"),
            ],
            // `KILL` cancels other queries and mutations, `SYSTEM` can stop or restart the
            // server, and `DETACH` takes a table out of use until it is attached again.
            Self::ClickHouse => &[
                ("DROP ", "DROP"),
                ("TRUNCATE ", "TRUNCATE"),
                ("GRANT ", "GRANT"),
                ("REVOKE ", "REVOKE"),
                ("KILL ", "KILL"),
                ("SYSTEM ", "SYSTEM"),
                ("DETACH ", "DETACH"),
            ],
            // `KILL` stops another session or its statement, `PURGE BINARY LOGS` and `RESET`
            // destroy the replication logs, and a `DROP` reaches data as well as objects.
            Self::Mysql => &[
                ("DROP ", "DROP"),
                ("TRUNCATE ", "TRUNCATE"),
                ("GRANT ", "GRANT"),
                ("REVOKE ", "REVOKE"),
                ("KILL ", "KILL"),
                ("PURGE ", "PURGE"),
                ("RESET ", "RESET"),
            ],
        }
    }

    /// Keywords that mark text the parser could not read as a write or a change of state.
    fn mutating_fallback_keywords(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Postgres => &[
                ("INSERT ", "INSERT"),
                ("UPDATE ", "UPDATE"),
                ("DELETE ", "DELETE"),
                ("ALTER ", "ALTER"),
                ("CREATE ", "CREATE"),
                ("MERGE ", "MERGE"),
            ],
            Self::Sqlite => &[
                ("INSERT ", "INSERT"),
                ("REPLACE ", "REPLACE"),
                ("UPDATE ", "UPDATE"),
                ("DELETE ", "DELETE"),
                ("ALTER ", "ALTER"),
                ("CREATE ", "CREATE"),
                ("ATTACH ", "ATTACH"),
                ("DETACH ", "DETACH"),
                ("VACUUM ", "VACUUM"),
                ("REINDEX ", "REINDEX"),
                ("ANALYZE ", "ANALYZE"),
                ("PRAGMA ", "PRAGMA"),
            ],
            // `SET` and `USE` change the session; `OPTIMIZE` and `RENAME` / `EXCHANGE`
            // rewrite or re-label tables; `ATTACH` brings a detached table back.
            Self::ClickHouse => &[
                ("INSERT ", "INSERT"),
                ("UPDATE ", "UPDATE"),
                ("DELETE ", "DELETE"),
                ("ALTER ", "ALTER"),
                ("CREATE ", "CREATE"),
                ("RENAME ", "RENAME"),
                ("EXCHANGE ", "EXCHANGE"),
                ("ATTACH ", "ATTACH"),
                ("OPTIMIZE ", "OPTIMIZE"),
                ("SET ", "SET"),
                ("USE ", "USE"),
            ],
            // Besides the writes: `INSTALL` and `LOAD` bring native code into the process,
            // `SET` / `RESET` / `PRAGMA` / `USE` change the session, `CALL` runs a procedure,
            // and `VACUUM` / `ANALYZE` / `CHECKPOINT` rewrite statistics or the file itself.
            Self::DuckDb => &[
                ("INSERT ", "INSERT"),
                ("REPLACE ", "REPLACE"),
                ("UPDATE ", "UPDATE"),
                ("DELETE ", "DELETE"),
                ("MERGE ", "MERGE"),
                ("ALTER ", "ALTER"),
                ("CREATE ", "CREATE"),
                ("INSTALL ", "INSTALL"),
                ("UNINSTALL ", "UNINSTALL"),
                ("LOAD ", "LOAD"),
                ("SET ", "SET"),
                ("RESET ", "RESET"),
                ("PRAGMA ", "PRAGMA"),
                ("USE ", "USE"),
                ("CALL ", "CALL"),
                ("VACUUM ", "VACUUM"),
                ("ANALYZE ", "ANALYZE"),
                ("CHECKPOINT ", "CHECKPOINT"),
                ("COMMENT ", "COMMENT"),
                ("BEGIN ", "BEGIN"),
                ("START ", "START"),
                ("COMMIT ", "COMMIT"),
                ("ROLLBACK ", "ROLLBACK"),
                ("SAVEPOINT ", "SAVEPOINT"),
                ("RELEASE ", "RELEASE"),
            ],
            // Besides the writes: `LOAD DATA` fills a table from a file on the server, `HANDLER`
            // bypasses the optimizer to read rows directly, `CALL` runs a stored program, the
            // `PREPARE` family runs text prepared earlier, `LOCK` / `UNLOCK` hold table locks,
            // `FLUSH` resets server caches, and `SET` / `USE` change the session.
            Self::Mysql => &[
                ("INSERT ", "INSERT"),
                ("REPLACE ", "REPLACE"),
                ("UPDATE ", "UPDATE"),
                ("DELETE ", "DELETE"),
                ("ALTER ", "ALTER"),
                ("CREATE ", "CREATE"),
                ("RENAME ", "RENAME"),
                ("LOAD ", "LOAD"),
                ("HANDLER ", "HANDLER"),
                ("CALL ", "CALL"),
                ("PREPARE ", "PREPARE"),
                ("EXECUTE ", "EXECUTE"),
                ("DEALLOCATE ", "DEALLOCATE"),
                ("LOCK ", "LOCK"),
                ("UNLOCK ", "UNLOCK"),
                ("FLUSH ", "FLUSH"),
                ("SET ", "SET"),
                ("USE ", "USE"),
                ("ANALYZE ", "ANALYZE"),
                ("OPTIMIZE ", "OPTIMIZE"),
                ("REPAIR ", "REPAIR"),
                ("CHECK ", "CHECK"),
                ("INSTALL ", "INSTALL"),
                ("UNINSTALL ", "UNINSTALL"),
                ("BINLOG ", "BINLOG"),
                ("SAVEPOINT ", "SAVEPOINT"),
                ("ROLLBACK ", "ROLLBACK"),
                ("COMMIT ", "COMMIT"),
                ("BEGIN ", "BEGIN"),
                ("START ", "START"),
            ],
        }
    }

    /// Quotes an identifier the way servers of this dialect read one: with backticks for
    /// MySQL and MariaDB, whose servers read a double-quoted name as a string literal
    /// unless `ANSI_QUOTES` is set, and with double quotes everywhere else. An embedded
    /// quote is doubled, so a crafted name stays one identifier.
    fn quote_ident(self, ident: &str) -> String {
        match self {
            Self::Mysql => format!("`{}`", ident.replace('`', "``")),
            _ => quote_sql_ident(ident),
        }
    }
}

/// The `SHOW` statements the MySQL grammar reads as a bare list of words, which only read:
/// `SHOW ENGINES`, `SHOW PLUGINS`, `SHOW PRIVILEGES`, `SHOW GRANTS`, `SHOW WARNINGS`,
/// `SHOW ERRORS`, `SHOW TRIGGERS`, `SHOW EVENTS`, `SHOW PROCEDURE STATUS`,
/// `SHOW FUNCTION STATUS`, `SHOW OPEN TABLES` and `SHOW PROFILES`. The words must be exactly
/// one of these: the rest of what the grammar reads this way is left out on purpose, since
/// `SHOW BINARY LOGS` and `SHOW BINLOG EVENTS` expose the replication log and its contents,
/// and `SHOW MASTER STATUS`, `SHOW BINARY LOG STATUS`, `SHOW SLAVE STATUS`,
/// `SHOW REPLICA STATUS` and `SHOW ALL SLAVES STATUS` describe the replication source.
fn is_plain_show_variable(stmt: &Statement) -> bool {
    let Statement::ShowVariable { variable } = stmt else {
        return false;
    };
    const PLAIN: &[&str] = &[
        "ENGINES",
        "PLUGINS",
        "PRIVILEGES",
        "GRANTS",
        "WARNINGS",
        "ERRORS",
        "TRIGGERS",
        "EVENTS",
        "PROCEDURE STATUS",
        "FUNCTION STATUS",
        "OPEN TABLES",
        "PROFILES",
    ];
    let words: Vec<String> = variable
        .iter()
        .map(|ident| ident.value.to_ascii_uppercase())
        .collect();
    !words.is_empty()
        && (PLAIN.contains(&words.join(" ").as_str())
            // `SHOW @@name` reads one system variable.
            || words.iter().all(|word| word.starts_with("@@")))
}

/// MongoDB query/aggregation operators that execute server-side JavaScript.
const MONGO_JS_OPERATORS: &[&str] = &["$where", "$function", "$accumulator"];

/// Aggregation stages refused under every policy: `$changeStream` yields a tailable cursor that
/// never ends (the per-command `maxTimeMS` cannot stop the `getMore` loop, so the request and
/// its pooled connection hang), while `$currentOp` / `$listLocalSessions` expose server-wide
/// administrative state.
const MONGO_FORBIDDEN_STAGES: &[&str] = &["$changeStream", "$currentOp", "$listLocalSessions"];

/// `find` options that turn the cursor into a never-ending tailable one.
const MONGO_FIND_FORBIDDEN_OPTIONS: &[&str] = &["tailable", "awaitData"];

/// MongoDB commands that only read, in the order the executor resolves them. The classifier
/// labels no other command a safe read.
const MONGO_READ_COMMANDS: &[&str] = &["aggregate", "count", "distinct", "find"];

/// Key that selects the JavaScript engine for `$function` / `$accumulator` style payloads.
const MONGO_JS_LANG_KEY: &str = "lang";

/// Hard ceiling on nesting depth accepted while scanning a MongoDB document for JavaScript.
const MAX_MONGO_WALK_DEPTH: u32 = 64;

/// Guardrails enforced around every query execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPolicy {
    pub readonly: bool,
    pub max_rows: usize,
    pub timeout_ms: u64,
}

impl ExecutionPolicy {
    /// Policy for CLI and desktop workbench executions.
    #[must_use]
    pub fn for_profile(
        profile: &ConnectionProfile,
        allow_write: bool,
        max_rows: Option<usize>,
        timeout_ms: Option<u64>,
    ) -> Self {
        Self {
            readonly: profile.readonly || !allow_write,
            max_rows: max_rows.unwrap_or(DEFAULT_MAX_ROWS).max(1),
            timeout_ms: timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS).max(100),
        }
    }

    /// Strict policy for MCP tool invocations:
    /// - Always readonly (MCP structurally excludes mutating/destructive operations).
    /// - Row limit clamped to `1..=1000` (default `100`).
    /// - Timeout clamped to `100..=60_000` ms (default `10_000` ms).
    #[must_use]
    pub fn for_mcp(
        _profile: &ConnectionProfile,
        requested_rows: Option<usize>,
        requested_timeout_ms: Option<u64>,
    ) -> Self {
        let rows = requested_rows
            .unwrap_or(MCP_DEFAULT_MAX_ROWS)
            .clamp(1, MCP_HARD_MAX_ROWS);
        let timeout = requested_timeout_ms
            .unwrap_or(DEFAULT_TIMEOUT_MS)
            .clamp(100, 60_000);
        Self {
            readonly: true,
            max_rows: rows,
            timeout_ms: timeout,
        }
    }
}

/// Risk level assigned to a query before execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryRiskLevel {
    SafeRead,
    Mutating,
    Destructive,
}

impl QueryRiskLevel {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::SafeRead => "Safe Read",
            Self::Mutating => "Mutating",
            Self::Destructive => "⚠ Destructive",
        }
    }
}

/// Specific hazard identified in a query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryHazard {
    pub code: String,
    pub message: String,
    pub severity: QueryRiskLevel,
}

/// Full classification of a SQL or MongoDB command for UI badges and confirmation dialogs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryClassification {
    pub risk: QueryRiskLevel,
    pub verb: String,
    pub hazards: Vec<QueryHazard>,
    pub requires_typed_confirmation: bool,
}

/// Classifies a SQL, MongoDB, or Redis query into `SafeRead`, `Mutating`, or `Destructive`
/// and lists any detected hazards.
///
/// Fails closed for every driver: SQL that does not parse or whose `SELECT` calls a function
/// outside the allow-list of its dialect ([`ALLOWED_READONLY_FUNCTIONS`] for PostgreSQL,
/// [`ALLOWED_SQLITE_READONLY_FUNCTIONS`] for SQLite,
/// [`ALLOWED_MYSQL_READONLY_FUNCTIONS`] for MySQL and MariaDB), a MongoDB command that is not a
/// recognised read (`find` / `aggregate` / `count` / `distinct`), and a Redis batch holding
/// anything but a command in [`REDIS_READONLY_COMMANDS`] are never `SafeRead`, so history
/// redacts them and MCP excludes them.
#[must_use]
pub fn classify_query(driver: DriverKind, query: &str, env: EnvironmentTag) -> QueryClassification {
    let mut hazards = Vec::new();
    let (mut risk, verb) = match driver {
        DriverKind::Postgres => classify_sql_for(SqlDialect::Postgres, query, &mut hazards),
        DriverKind::Sqlite => classify_sql_for(SqlDialect::Sqlite, query, &mut hazards),
        DriverKind::ClickHouse => classify_sql_for(SqlDialect::ClickHouse, query, &mut hazards),
        DriverKind::Mysql | DriverKind::MariaDb => {
            classify_sql_for(SqlDialect::Mysql, query, &mut hazards)
        }
        DriverKind::DuckDb => classify_sql_for(SqlDialect::DuckDb, query, &mut hazards),
        DriverKind::Mongo => classify_mongo(query, &mut hazards),
        DriverKind::Redis => classify_redis(query, &mut hazards),
    };

    if env == EnvironmentTag::Prod && risk != QueryRiskLevel::SafeRead {
        hazards.push(QueryHazard {
            code: "prod_mutation".into(),
            message: "Targets a production (prod) connection profile".into(),
            severity: risk,
        });
        if risk == QueryRiskLevel::Mutating {
            // Prod mutations require explicit typed confirmation per DESIGN.md.
            return QueryClassification {
                risk,
                verb,
                hazards,
                requires_typed_confirmation: true,
            };
        }
    }

    let requires_typed_confirmation = risk == QueryRiskLevel::Destructive;
    if hazards
        .iter()
        .any(|h| h.severity == QueryRiskLevel::Destructive)
    {
        risk = QueryRiskLevel::Destructive;
    }

    QueryClassification {
        risk,
        verb,
        hazards,
        requires_typed_confirmation,
    }
}

fn push_hazard(
    hazards: &mut Vec<QueryHazard>,
    code: &str,
    message: impl Into<String>,
    severity: QueryRiskLevel,
) {
    hazards.push(QueryHazard {
        code: code.to_string(),
        message: message.into(),
        severity,
    });
}

/// The message of a walker error that carries one (`ReadOnlyViolation` / `Query`), prefixed
/// so it can be appended to the hazard that reports it.
fn readonly_error_detail(err: &QdxError) -> String {
    match err {
        QdxError::ReadOnlyViolation(message) | QdxError::Query(message) => format!(": {message}"),
        _ => String::new(),
    }
}

/// Parses `query` with the grammar of `dialect`, bounding its size, nesting and operator
/// count first, and classifies each statement.
fn classify_sql_for(
    dialect: SqlDialect,
    query: &str,
    hazards: &mut Vec<QueryHazard>,
) -> (QueryRiskLevel, String) {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return (QueryRiskLevel::SafeRead, "SELECT".into());
    }

    // A literal the two backslash readings lex differently, or a dollar-quote tag two lexers
    // could split differently, cannot be trusted whichever way the parser reads it, so it is
    // never classified from the parse: the fallback below fails closed.
    let parsed = check_sql_input_limits_in(trimmed, dialect)
        .and_then(|()| ensure_no_backslash_quote_differential_in(trimmed, dialect.lexicon()))
        .and_then(|()| ensure_no_dollar_quote_tag_differential_in(trimmed, dialect.lexicon()))
        .and_then(|()| {
            Parser::parse_sql(&*dialect.parser(), trimmed)
                .map_err(|err| QdxError::Query(err.to_string()))
        });
    match parsed {
        Ok(stmts) if !stmts.is_empty() => {
            let mut max_risk = QueryRiskLevel::SafeRead;
            let mut primary_verb = "SELECT".to_string();
            for stmt in &stmts {
                let (r, v) = classify_sql_stmt_for(dialect, stmt, hazards);
                if r >= max_risk {
                    max_risk = r;
                    primary_verb = v;
                }
            }
            (max_risk, primary_verb)
        }
        _ => classify_sql_fallback_for(dialect, trimmed, hazards),
    }
}

fn classify_sql_stmt_for(
    dialect: SqlDialect,
    stmt: &Statement,
    hazards: &mut Vec<QueryHazard>,
) -> (QueryRiskLevel, String) {
    // Statements that exist for one dialect only. `DETACH` has no place here: the grammar
    // does not know it, so its risk is read from the keyword (see `classify_sql_fallback_for`).
    match (dialect, stmt) {
        (SqlDialect::Sqlite, Statement::AttachDatabase { .. }) => {
            push_hazard(
                hazards,
                "attach",
                "ATTACH adds another database file to what this connection can read and write",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "ATTACH".into());
        }
        (SqlDialect::Sqlite, Statement::Vacuum(vacuum)) => {
            // `VACUUM INTO 'file'` writes a copy of the database to a file the caller names.
            if vacuum.to_string().to_ascii_uppercase().contains(" INTO ") {
                push_hazard(
                    hazards,
                    "vacuum_into",
                    "VACUUM INTO writes a copy of the database to a file",
                    QueryRiskLevel::Destructive,
                );
                return (QueryRiskLevel::Destructive, "VACUUM INTO".into());
            }
            push_hazard(
                hazards,
                "vacuum",
                "VACUUM rebuilds the database file",
                QueryRiskLevel::Mutating,
            );
            return (QueryRiskLevel::Mutating, "VACUUM".into());
        }
        (SqlDialect::Sqlite, Statement::Pragma { .. }) => {
            push_hazard(
                hazards,
                "pragma",
                "PRAGMA changes database or connection settings",
                QueryRiskLevel::Mutating,
            );
            return (QueryRiskLevel::Mutating, "PRAGMA".into());
        }
        (SqlDialect::ClickHouse, Statement::Kill { .. }) => {
            push_hazard(
                hazards,
                "kill",
                "KILL cancels another connection, query, or mutation",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "KILL".into());
        }
        (SqlDialect::ClickHouse, Statement::OptimizeTable { .. }) => {
            push_hazard(
                hazards,
                "optimize",
                "OPTIMIZE rewrites the parts of a table",
                QueryRiskLevel::Mutating,
            );
            return (QueryRiskLevel::Mutating, "OPTIMIZE".into());
        }
        (SqlDialect::Mysql, Statement::Kill { .. }) => {
            push_hazard(
                hazards,
                "kill",
                "KILL closes another connection or stops its statement",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "KILL".into());
        }
        // `ATTACH` and `DETACH` move the boundaries of the connection: what files it can
        // reach.
        (
            SqlDialect::DuckDb,
            Statement::AttachDuckDBDatabase { .. } | Statement::DetachDuckDBDatabase { .. },
        ) => {
            let verb = statement_label_in(stmt, dialect);
            push_hazard(
                hazards,
                "attach",
                format!("{verb} moves the boundaries of what this connection can read and write"),
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, verb.into());
        }
        // `INSTALL` and `LOAD` bring native code into the process.
        (
            SqlDialect::DuckDb,
            Statement::Install { .. } | Statement::Load { .. },
        ) => {
            push_hazard(
                hazards,
                "load_extension",
                "INSTALL / LOAD bring native code (an extension) into the process",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "LOAD".into());
        }
        // `SET`, `RESET` and `USE` change the session, `PRAGMA` its settings.
        (
            SqlDialect::DuckDb,
            Statement::Set(_) | Statement::Reset(_) | Statement::Use(_) | Statement::Pragma { .. },
        ) => {
            let label = statement_label_in(stmt, dialect);
            push_hazard(
                hazards,
                "session_change",
                format!("Statement '{label}' changes the session or its settings"),
                QueryRiskLevel::Mutating,
            );
            return (QueryRiskLevel::Mutating, label.into());
        }
        // Only `SHOW TABLES` is a verified read for DuckDB; its other `SHOW` forms are never
        // marked as safe, since the parser may not read them the way DuckDB runs them.
        (
            SqlDialect::DuckDb,
            Statement::ShowVariable { .. }
            | Statement::ShowVariables { .. }
            | Statement::ShowColumns { .. }
            | Statement::ShowCreate { .. },
        ) => return (QueryRiskLevel::Mutating, "SHOW".into()),
        (
            SqlDialect::Mysql,
            Statement::LockTables { .. }
            | Statement::UnlockTables
            | Statement::Set(_)
            | Statement::Use(_),
        ) => {
            let label = statement_label_in(stmt, dialect);
            push_hazard(
                hazards,
                "session_change",
                format!("Statement '{label}' changes the session or holds table locks"),
                QueryRiskLevel::Mutating,
            );
            return (QueryRiskLevel::Mutating, label.into());
        }
        // SQLite has no `SHOW` and no `EXPLAIN TABLE`; what its grammar makes of those words
        // is nothing a user meant to run, and it is never a verified read.
        (
            SqlDialect::Sqlite,
            Statement::ExplainTable { .. }
            | Statement::ShowVariable { .. }
            | Statement::ShowVariables { .. }
            | Statement::ShowTables { .. }
            | Statement::ShowColumns { .. },
        ) => return (QueryRiskLevel::Mutating, "SHOW".into()),
        _ => {}
    }
    match stmt {
        Statement::Query(q) => {
            // The structural walk reaches every nested query, so a `SELECT ... INTO` or a
            // data-modifying CTE below the top level is caught here as well.
            if let Err(err) = ensure_query_readonly_in(q, dialect) {
                push_hazard(
                    hazards,
                    "mutating_query_clause",
                    format!(
                        "Query contains data-modifying CTE, SELECT ... INTO, or a row-locking \
                         clause (FOR UPDATE / FOR SHARE){}",
                        readonly_error_detail(&err)
                    ),
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "QUERY (WRITE)".into())
            } else if let Err(err) = ensure_query_functions_safe_in(q, dialect) {
                // The walker's own message names the refused function or the nesting limit.
                push_hazard(
                    hazards,
                    "unverified_read",
                    format!(
                        "Query cannot be verified as a safe read{}",
                        readonly_error_detail(&err)
                    ),
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "SELECT (UNVERIFIED)".into())
            } else {
                (QueryRiskLevel::SafeRead, "SELECT".into())
            }
        }
        Statement::Explain { statement, .. } => classify_sql_stmt_for(dialect, statement, hazards),
        // A bare `SHOW` of the MySQL grammar that only reads is listed in
        // [`is_plain_show_variable`]; any other is refused by the validator, so it is not a
        // safe read here either.
        Statement::ShowVariable { .. }
            if dialect == SqlDialect::Mysql && !is_plain_show_variable(stmt) =>
        {
            (QueryRiskLevel::Mutating, "SHOW".into())
        }
        Statement::ExplainTable { .. }
        | Statement::ShowCreate { .. }
        | Statement::ShowVariable { .. }
        | Statement::ShowVariables { .. }
        | Statement::ShowTables { .. }
        | Statement::ShowColumns { .. } => {
            // A `SHOW` the MySQL grammar reads with a `WHERE` filter is only as safe as the
            // expressions the server evaluates for it.
            match ensure_show_expressions_safe(stmt, dialect) {
                Ok(()) => (QueryRiskLevel::SafeRead, "SHOW".into()),
                Err(err) => {
                    push_hazard(
                        hazards,
                        "unverified_read",
                        format!(
                            "SHOW cannot be verified as a safe read{}",
                            readonly_error_detail(&err)
                        ),
                        QueryRiskLevel::Mutating,
                    );
                    (QueryRiskLevel::Mutating, "SHOW (UNVERIFIED)".into())
                }
            }
        }
        Statement::Drop { .. }
        | Statement::DropTrigger(_)
        | Statement::DropExtension(_)
        | Statement::DropOperator(_)
        | Statement::DropOperatorFamily(_)
        | Statement::DropOperatorClass(_) => {
            push_hazard(
                hazards,
                "drop",
                "DROP permanently removes database objects and data",
                QueryRiskLevel::Destructive,
            );
            (QueryRiskLevel::Destructive, "DROP".into())
        }
        Statement::Truncate(_) => {
            push_hazard(
                hazards,
                "truncate",
                "TRUNCATE removes all rows from the target table",
                QueryRiskLevel::Destructive,
            );
            (QueryRiskLevel::Destructive, "TRUNCATE".into())
        }
        Statement::Delete(del) => {
            if del.selection.is_none() {
                push_hazard(
                    hazards,
                    "delete_without_where",
                    "DELETE without a WHERE clause will delete every row in the table",
                    QueryRiskLevel::Destructive,
                );
                (QueryRiskLevel::Destructive, "DELETE".into())
            } else {
                push_hazard(
                    hazards,
                    "delete",
                    "DELETE modifies live table rows",
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "DELETE".into())
            }
        }
        Statement::Update(upd) => {
            if upd.selection.is_none() {
                push_hazard(
                    hazards,
                    "update_without_where",
                    "UPDATE without a WHERE clause will overwrite every row in the table",
                    QueryRiskLevel::Destructive,
                );
                (QueryRiskLevel::Destructive, "UPDATE".into())
            } else {
                push_hazard(
                    hazards,
                    "update",
                    "UPDATE modifies live table rows",
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "UPDATE".into())
            }
        }
        Statement::AlterTable(alter) => {
            let has_drop = alter.operations.iter().any(|op| {
                matches!(
                    op,
                    AlterTableOperation::DropColumn { .. }
                        | AlterTableOperation::DropConstraint { .. }
                        | AlterTableOperation::DropPrimaryKey { .. }
                        | AlterTableOperation::DropPartitions { .. }
                ) || op.to_string().to_ascii_uppercase().starts_with("DROP")
            });
            if has_drop {
                push_hazard(
                    hazards,
                    "alter_drop",
                    "ALTER TABLE ... DROP removes columns, constraints, or partitions",
                    QueryRiskLevel::Destructive,
                );
                (QueryRiskLevel::Destructive, "ALTER DROP".into())
            } else {
                push_hazard(
                    hazards,
                    "alter",
                    "ALTER modifies table schema",
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "ALTER".into())
            }
        }
        Statement::Grant { .. } | Statement::Revoke { .. } => {
            push_hazard(
                hazards,
                "privilege_change",
                "GRANT/REVOKE alters database access privileges",
                QueryRiskLevel::Destructive,
            );
            (QueryRiskLevel::Destructive, "GRANT/REVOKE".into())
        }
        Statement::Copy { target, .. } => {
            let target_str = format!("{target:?}").to_ascii_uppercase();
            if target_str.contains("PROGRAM")
                || stmt.to_string().to_ascii_uppercase().contains(" PROGRAM ")
            {
                push_hazard(
                    hazards,
                    "copy_program",
                    "COPY ... PROGRAM executes an OS shell command on the database host",
                    QueryRiskLevel::Destructive,
                );
                (QueryRiskLevel::Destructive, "COPY PROGRAM".into())
            } else {
                push_hazard(
                    hazards,
                    "copy",
                    "COPY reads/writes bulk table data",
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "COPY".into())
            }
        }
        // `REPLACE` is read as an INSERT here: it deletes every row that collides with one
        // it writes, so it is ranked with the statements that remove data.
        Statement::Insert(insert) if insert.replace_into => {
            push_hazard(
                hazards,
                "replace",
                "REPLACE deletes each row that collides with a row it writes",
                QueryRiskLevel::Destructive,
            );
            (QueryRiskLevel::Destructive, "REPLACE".into())
        }
        Statement::Insert(_) | Statement::Merge { .. } => {
            push_hazard(
                hazards,
                "write_dml",
                "Statement inserts or merges live rows",
                QueryRiskLevel::Mutating,
            );
            (QueryRiskLevel::Mutating, statement_label(stmt).into())
        }
        other => {
            let upper = other.to_string().to_ascii_uppercase();
            if upper.starts_with("VACUUM") && upper.contains("FULL") {
                push_hazard(
                    hazards,
                    "vacuum_full",
                    "VACUUM FULL takes an exclusive table lock and rewrites the table",
                    QueryRiskLevel::Destructive,
                );
                (QueryRiskLevel::Destructive, "VACUUM FULL".into())
            } else {
                let label = statement_label_in(other, dialect);
                push_hazard(
                    hazards,
                    "ddl_or_write",
                    format!("Statement '{label}' modifies schema or database state"),
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, label.into())
            }
        }
    }
}

/// Whether uppercased `text` contains `keyword`, which is written with the space that follows
/// it: one that ends the text (`REINDEX` on its own) counts too.
fn has_keyword(text: &str, keyword: &'static str) -> bool {
    text.contains(keyword) || text.ends_with(keyword.trim_end())
}

/// Keyword-level classification for text the parser rejected or never saw (oversized, too
/// deeply nested, or no statement at all). Anything without keyword evidence of a specific
/// write is `Mutating`, never `SafeRead`. The keywords are those of `dialect`: `DETACH`,
/// `VACUUM INTO` and some `PRAGMA` forms exist in SQLite but not in its grammar here, so the
/// risk of such text is read from its keywords instead of from a parse.
fn classify_sql_fallback_for(
    dialect: SqlDialect,
    query: &str,
    hazards: &mut Vec<QueryHazard>,
) -> (QueryRiskLevel, String) {
    let upper = query.to_ascii_uppercase();
    // `VACUUM [schema] INTO 'file'` writes a copy of the database to a file the caller names.
    if dialect == SqlDialect::Sqlite && upper.starts_with("VACUUM") && upper.contains(" INTO ") {
        push_hazard(
            hazards,
            "vacuum_into",
            "VACUUM INTO writes a copy of the database to a file",
            QueryRiskLevel::Destructive,
        );
        return (QueryRiskLevel::Destructive, "VACUUM INTO".into());
    }
    for (keyword, verb) in dialect.destructive_fallback_keywords() {
        if has_keyword(&upper, keyword) {
            push_hazard(
                hazards,
                "destructive_keyword",
                format!(
                    "Contains potentially destructive SQL keyword '{}'",
                    verb.trim()
                ),
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, (*verb).into());
        }
    }
    if upper.contains("DELETE ") && !upper.contains(" WHERE ") {
        push_hazard(
            hazards,
            "delete_without_where",
            "DELETE appears to have no WHERE clause",
            QueryRiskLevel::Destructive,
        );
        return (QueryRiskLevel::Destructive, "DELETE".into());
    }
    if upper.contains("UPDATE ") && !upper.contains(" WHERE ") {
        push_hazard(
            hazards,
            "update_without_where",
            "UPDATE appears to have no WHERE clause",
            QueryRiskLevel::Destructive,
        );
        return (QueryRiskLevel::Destructive, "UPDATE".into());
    }
    for (keyword, verb) in dialect.mutating_fallback_keywords() {
        if has_keyword(&upper, keyword) {
            push_hazard(
                hazards,
                "mutating_keyword",
                format!("Contains write SQL keyword '{verb}'"),
                QueryRiskLevel::Mutating,
            );
            return (QueryRiskLevel::Mutating, (*verb).into());
        }
    }
    // Unparsable, oversized, or empty text can never be verified as a read: fail closed.
    push_hazard(
        hazards,
        "unparsable_sql",
        "Statement is not valid SQL (or is empty), so it cannot be verified as a safe read",
        QueryRiskLevel::Mutating,
    );
    (QueryRiskLevel::Mutating, "SQL".into())
}

/// Classifies a JSON-encoded MongoDB command. Fails closed: only a recognised read command
/// ([`MONGO_READ_COMMANDS`]) naming a collection is a `SafeRead`. Text that is not JSON, JSON
/// that is not an object, and every other command name are `Mutating` at least, because none
/// of them can be verified as a read.
fn classify_mongo(query: &str, hazards: &mut Vec<QueryHazard>) -> (QueryRiskLevel, String) {
    let trimmed = query.trim();
    // An empty editor is no command at all (the executor refuses it), as in `classify_sql`.
    if trimmed.is_empty() {
        return (QueryRiskLevel::SafeRead, "find".into());
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        // Not JSON: shell syntax such as `db.orders.drop()`, truncated input, stray text.
        // Keyword evidence of a destructive operation still raises the risk; everything else
        // fails closed as a command that cannot be verified.
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("drop")
            || lower.contains("$out")
            || lower.contains("$merge")
            || lower.contains("$bulkwrite")
        {
            push_hazard(
                hazards,
                "mongo_destructive",
                "Contains potentially destructive MongoDB operation",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "mongo".into());
        }
        push_hazard(
            hazards,
            "unparsable_mongo",
            "Text is not a valid MongoDB JSON command, so it cannot be verified as a safe read",
            QueryRiskLevel::Mutating,
        );
        return (QueryRiskLevel::Mutating, "mongo".into());
    };
    let Some(obj) = val.as_object() else {
        // Valid JSON that is not a command object: an array, a string, a number, or `null`.
        push_hazard(
            hazards,
            "unparsable_mongo",
            "MongoDB command must be a JSON object, so it cannot be verified as a safe read",
            QueryRiskLevel::Mutating,
        );
        return (QueryRiskLevel::Mutating, "mongo".into());
    };

    if has_mongo_js_map(obj) {
        push_hazard(
            hazards,
            "mongo_js_execution",
            "Contains server-side JavaScript operator ($where / $function / $accumulator)",
            QueryRiskLevel::Destructive,
        );
        return (QueryRiskLevel::Destructive, "JS/$where".into());
    }

    for destructive_key in [
        "drop",
        "dropCollection",
        "dropDatabase",
        "dropIndex",
        "dropIndexes",
        "renameCollection",
        "runCommand",
    ] {
        if obj.contains_key(destructive_key) {
            push_hazard(
                hazards,
                "mongo_drop_or_admin",
                format!(
                    "MongoDB command '{destructive_key}' drops or alters collections/admin state"
                ),
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, destructive_key.into());
        }
    }

    if obj.contains_key("deleteMany") {
        let empty_filter = obj
            .get("filter")
            .and_then(Value::as_object)
            .is_none_or(|m| m.is_empty());
        if empty_filter {
            push_hazard(
                hazards,
                "mongo_delete_all",
                "deleteMany with empty filter {} deletes every document in the collection",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "deleteMany".into());
        }
        push_hazard(
            hazards,
            "mongo_delete",
            "deleteMany removes matching documents",
            QueryRiskLevel::Mutating,
        );
        return (QueryRiskLevel::Mutating, "deleteMany".into());
    }

    if obj.contains_key("updateMany") {
        let empty_filter = obj
            .get("filter")
            .and_then(Value::as_object)
            .is_none_or(|m| m.is_empty());
        if empty_filter {
            push_hazard(
                hazards,
                "mongo_update_all",
                "updateMany with empty filter {} updates every document in the collection",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "updateMany".into());
        }
        push_hazard(
            hazards,
            "mongo_update",
            "updateMany modifies matching documents",
            QueryRiskLevel::Mutating,
        );
        return (QueryRiskLevel::Mutating, "updateMany".into());
    }

    for mutating_key in [
        "insertOne",
        "insertMany",
        "updateOne",
        "deleteOne",
        "createIndex",
    ] {
        if obj.contains_key(mutating_key) {
            push_hazard(
                hazards,
                "mongo_write",
                format!("MongoDB write command '{mutating_key}' modifies collection data"),
                QueryRiskLevel::Mutating,
            );
            return (QueryRiskLevel::Mutating, mutating_key.into());
        }
    }

    if obj.contains_key("aggregate")
        && let Some(pipeline) = obj.get("pipeline").and_then(Value::as_array)
        && validate_pipeline_readonly(pipeline).is_err()
    {
        push_hazard(
            hazards,
            "mongo_pipeline_write",
            "Aggregation pipeline contains $out, $merge, $bulkWrite, $where, $function, or $accumulator",
            QueryRiskLevel::Destructive,
        );
        return (QueryRiskLevel::Destructive, "aggregate".into());
    }

    // Only a recognised read command naming a collection is a verified read, whichever other
    // keys ride along: the executor dispatches on the same keys. Anything else is an
    // unrecognised or malformed command and fails closed.
    if let Some(verb) = MONGO_READ_COMMANDS
        .iter()
        .copied()
        .find(|verb| names_collection(obj, verb))
    {
        return (QueryRiskLevel::SafeRead, verb.into());
    }
    push_hazard(
        hazards,
        "mongo_unknown_command",
        "Unrecognised or malformed MongoDB command: it cannot be verified as a safe read",
        QueryRiskLevel::Mutating,
    );
    (QueryRiskLevel::Mutating, "mongo".into())
}

/// True when `obj` runs the read command `verb` against a named collection, which is what
/// [`parse_and_validate_mongo_command`] dispatches on.
fn names_collection(obj: &serde_json::Map<String, Value>, verb: &str) -> bool {
    obj.get(verb)
        .and_then(Value::as_str)
        .is_some_and(|collection| !collection.trim().is_empty())
}

/// Result of building a validated read-only SQL browse query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltSqlBrowseQuery {
    pub sql: String,
    pub has_user_limit: bool,
}

fn strip_trailing_semicolons(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        match trimmed.strip_suffix(';') {
            Some(rest) => s = rest,
            None => return trimmed,
        }
    }
}

fn is_keyword_boundary(ch: Option<char>) -> bool {
    match ch {
        None => true,
        Some(c) => c.is_ascii_whitespace() || c == '(',
    }
}

fn starts_with_keyword(s: &str, kw: &str) -> bool {
    let Some(prefix) = s.get(..kw.len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(kw) {
        return false;
    }
    let next = s[kw.len()..].chars().next();
    is_keyword_boundary(next)
}

fn strip_leading_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let prefix = s.get(..kw.len())?;
    if !prefix.eq_ignore_ascii_case(kw) {
        return None;
    }
    let rest = &s[kw.len()..];
    let next = rest.chars().next()?;
    if next.is_ascii_whitespace() || next == '(' {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn starts_with_two_word_clause(s: &str, first: &str, second: &str) -> bool {
    let Some(rest) = strip_leading_keyword(s, first) else {
        return false;
    };
    starts_with_keyword(rest, second)
}

fn starts_with_clause_keyword(s: &str) -> bool {
    starts_with_keyword(s, "WHERE")
        || starts_with_two_word_clause(s, "ORDER", "BY")
        || starts_with_two_word_clause(s, "GROUP", "BY")
        || starts_with_keyword(s, "HAVING")
        || starts_with_keyword(s, "LIMIT")
        || starts_with_keyword(s, "OFFSET")
        || starts_with_keyword(s, "FETCH")
}

fn starts_with_full_query_keyword(s: &str) -> bool {
    starts_with_keyword(s, "SELECT")
        || starts_with_keyword(s, "WITH")
        || starts_with_keyword(s, "TABLE")
        || starts_with_keyword(s, "VALUES")
}

/// Parses `sql` (text assembled by [`build_sql_browse_query_in`]) with the grammar of
/// `dialect` and enforces the readonly rules on it. Returns the validated query together with
/// its `Display` rendering, re-verified by [`ensure_rendered_statement_matches_in`]: the
/// rendering, never the assembled text, is what the caller may execute, because the policy
/// checks ran on the parse and only the rendering is guaranteed to mean the same thing to the
/// server (or, for SQLite, to the engine) that runs it.
fn parse_single_readonly_query_in(sql: &str, dialect: SqlDialect) -> Result<(Query, String)> {
    check_sql_input_limits_in(sql, dialect)?;
    ensure_no_backslash_quote_differential_in(sql, dialect.lexicon())?;
    ensure_no_dollar_quote_tag_differential_in(sql, dialect.lexicon())?;
    let stmts = Parser::parse_sql(&*dialect.parser(), sql)
        .map_err(|err| QdxError::Query(format!("invalid SQL filter expression: {err}")))?;
    if stmts.len() != 1 {
        return Err(QdxError::ReadOnlyViolation(
            "browse query must contain a single SQL statement".into(),
        ));
    }
    ensure_sql_statement_readonly_in(&stmts[0], dialect)?;
    let rendered = stmts[0].to_string();
    ensure_rendered_statement_matches_in(&stmts[0], &rendered, true, dialect)?;
    match stmts.into_iter().next() {
        Some(Statement::Query(query)) => Ok((*query, rendered)),
        Some(other) => Err(QdxError::ReadOnlyViolation(format!(
            "statement '{}' is not permitted in browse mode",
            statement_label_in(&other, dialect)
        ))),
        None => Err(QdxError::Query("SQL query contains no statements".into())),
    }
}

/// The PostgreSQL-only form, kept for the tests that exercise these directly.
#[cfg(test)]
/// [`parse_single_readonly_query_in`] with the grammar and rules of PostgreSQL.
fn parse_single_readonly_query(sql: &str) -> Result<(Query, String)> {
    parse_single_readonly_query_in(sql, SqlDialect::Postgres)
}

/// Strips trailing semicolons and optional leading `WHERE` / `AND` / `OR` keywords
/// from a SQL filter predicate.
pub fn normalize_sql_where_clause(filter: &str) -> &str {
    let mut s = strip_trailing_semicolons(filter);
    if let Some(rest) = strip_leading_keyword(s, "WHERE") {
        s = rest;
    }
    if let Some(rest) = strip_leading_keyword(s, "AND") {
        s = rest;
    } else if let Some(rest) = strip_leading_keyword(s, "OR") {
        s = rest;
    }
    s.trim()
}

/// Rejects oversized, deeply nested, or comment-bearing `filter` / `order_by` text. Comments
/// are refused because the browse builder appends `LIMIT` / `OFFSET` as raw text: a trailing
/// `--` or `/*` would otherwise comment the appended clause out and run the query unbounded.
/// A literal the two backslash readings lex differently is refused here too, on the raw caller
/// text, before any clause is normalised or spliced into a statement, and so is a dollar-quote
/// tag that two lexers could split differently. `lexicon` is that of the driver the clause is
/// for, so a quote inside a quoted name (`` `it's` ``, `[it's]` in SQLite) hides no comment.
fn ensure_clause_safe(label: &str, clause: &str, dialect: SqlDialect) -> Result<()> {
    let lexicon = dialect.lexicon();
    check_sql_input_limits_in(clause, dialect)?;
    ensure_no_backslash_quote_differential_in(clause, lexicon)?;
    ensure_no_dollar_quote_tag_differential_in(clause, lexicon)?;
    if let Some(token) = find_sql_comment_in(clause, lexicon) {
        return Err(QdxError::ReadOnlyViolation(format!(
            "SQL comments are not permitted in the {label} clause (found '{token}')"
        )));
    }
    Ok(())
}

/// Validates a SQL WHERE predicate (with or without a leading `WHERE` keyword)
/// so `count_rows` cannot execute stacked statements or data-modifying expressions.
/// The predicate is read with the PostgreSQL grammar; see
/// [`validate_sql_where_clause_for_driver`] for the other SQL dialects.
pub fn validate_sql_where_clause(filter: &str) -> Result<()> {
    validate_sql_where_clause_in(filter, SqlDialect::Postgres).map(|_| ())
}

/// [`validate_sql_where_clause`] for the SQL dialect `driver` speaks, returning the
/// normalised predicate (a leading `WHERE` / `AND` / `OR` and trailing semicolons removed; empty
/// when there is none).
///
/// The predicate is only ever vetted as a fragment. A statement that splices it in is still
/// validated as a whole, as the drivers do before they run anything.
pub fn validate_sql_where_clause_for_driver(driver: DriverKind, filter: &str) -> Result<String> {
    validate_sql_where_clause_in(filter, SqlDialect::for_driver(driver)?)
}

fn validate_sql_where_clause_in(filter: &str, dialect: SqlDialect) -> Result<String> {
    let lexicon = dialect.lexicon();
    ensure_clause_safe("filter", filter, dialect)?;
    let trimmed = normalize_sql_where_clause(filter);
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let synthetic = format!("SELECT 1 FROM _qdx_filter_probe WHERE {trimmed}");
    // Checked on the exact text handed to the parser, not only on the caller's clause.
    check_sql_input_limits_in(&synthetic, dialect)?;
    ensure_no_backslash_quote_differential_in(&synthetic, lexicon)?;
    ensure_no_dollar_quote_tag_differential_in(&synthetic, lexicon)?;
    let stmts = Parser::parse_sql(&*dialect.parser(), &synthetic)
        .map_err(|err| QdxError::Query(format!("invalid SQL filter expression: {err}")))?;
    if stmts.len() != 1 {
        return Err(QdxError::ReadOnlyViolation(
            "filter expression must contain a single SQL predicate".into(),
        ));
    }
    ensure_sql_statement_readonly_in(&stmts[0], dialect)?;
    Ok(trimmed.to_string())
}

/// Builds a validated, single-statement, read-only SQL browse query for PostgreSQL.
/// See [`build_sql_browse_query_in`] for what is accepted, and
/// [`build_sql_browse_query_for_driver`] for the other SQL dialects.
pub fn build_sql_browse_query(
    target_sql: &str,
    filter: Option<&str>,
    order_by: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<BuiltSqlBrowseQuery> {
    build_sql_browse_query_in(
        SqlDialect::Postgres,
        target_sql,
        filter,
        order_by,
        limit,
        offset,
    )
}

/// Builds the validated, single-statement, read-only query that browses `request.container`
/// under the SQL dialect `driver` speaks, bounded by `policy` (the row cap at most).
///
/// The object is named `"namespace"."container"` with every embedded quote doubled, so a
/// crafted name stays one identifier, as `` `namespace`.`container` `` for MySQL and MariaDB,
/// whose servers read a double-quoted name as a string literal unless `ANSI_QUOTES` is set;
/// the driver refuses namespaces it does not expose.
pub fn build_sql_browse_query_for_driver(
    driver: DriverKind,
    request: &BrowseRequest,
    policy: &ExecutionPolicy,
) -> Result<BuiltSqlBrowseQuery> {
    let dialect = SqlDialect::for_driver(driver)?;
    let target = format!(
        "{}.{}",
        dialect.quote_ident(&request.namespace),
        dialect.quote_ident(&request.container)
    );
    build_sql_browse_query_in(
        dialect,
        &target,
        request.filter.as_deref(),
        request.order_by.as_deref(),
        request.limit.min(policy.max_rows),
        request.offset,
    )
}

/// Quotes an SQL identifier with double quotes, doubling any embedded quote.
fn quote_sql_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Builds a validated, single-statement, read-only SQL query for the browse bar.
///
/// Accepts bare predicates (`status = 'active'`), leading `WHERE`/`AND`/`OR`,
/// standalone clauses (`ORDER BY id DESC`, `LIMIT 10`, `OFFSET 5`, `GROUP BY ...`),
/// combined clauses, trailing semicolons, and full read-only `SELECT`/`WITH`/`TABLE`/`VALUES` queries.
///
/// The returned `sql` is always the rendering of the statement that passed validation, never
/// the assembled text: caller text is parsed, and the `Display` form of the validated AST
/// (re-verified by [`ensure_rendered_statement_matches_in`]) is what is returned. Clauses appended
/// after a first validation are themselves re-validated the same way, so the caller executes
/// exactly the string whose AST was checked.
fn build_sql_browse_query_in(
    dialect: SqlDialect,
    target_sql: &str,
    filter: Option<&str>,
    order_by: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<BuiltSqlBrowseQuery> {
    for (label, clause) in [("filter", filter), ("order-by", order_by)] {
        if let Some(clause) = clause {
            ensure_clause_safe(label, clause, dialect)?;
        }
    }

    let fetch_limit = limit.saturating_add(1);
    let cleaned = filter.map(strip_trailing_semicolons).unwrap_or("");
    let cleaned_order = order_by
        .map(strip_trailing_semicolons)
        .map(|s| {
            if let Some(rest) = strip_leading_keyword(s, "ORDER")
                && let Some(after_by) = strip_leading_keyword(rest, "BY")
            {
                after_by
            } else {
                s
            }
        })
        .filter(|s| !s.is_empty());

    if cleaned.is_empty() {
        let mut sql = format!("SELECT * FROM {target_sql}");
        if let Some(ord) = cleaned_order {
            sql.push_str(" ORDER BY ");
            sql.push_str(ord);
        }
        sql.push_str(&format!(" LIMIT {fetch_limit} OFFSET {offset}"));
        let (_, rendered) = parse_single_readonly_query_in(&sql, dialect)?;
        return Ok(BuiltSqlBrowseQuery {
            sql: rendered,
            has_user_limit: false,
        });
    }

    // `sql` starts as the verified rendering of the statement parsed so far.
    let (parsed_query, mut sql) = if starts_with_full_query_keyword(cleaned) {
        parse_single_readonly_query_in(cleaned, dialect)?
    } else if starts_with_clause_keyword(cleaned) {
        let clause_candidate = format!("SELECT * FROM {target_sql} {cleaned}");
        match parse_single_readonly_query_in(&clause_candidate, dialect) {
            Ok(parsed) => parsed,
            Err(QdxError::ReadOnlyViolation(msg)) => {
                return Err(QdxError::ReadOnlyViolation(msg));
            }
            Err(_) => {
                let pred = normalize_sql_where_clause(cleaned);
                if pred.is_empty() {
                    let candidate = format!("SELECT * FROM {target_sql}");
                    parse_single_readonly_query_in(&candidate, dialect)?
                } else {
                    let candidate = format!("SELECT * FROM {target_sql} WHERE {pred}");
                    parse_single_readonly_query_in(&candidate, dialect)?
                }
            }
        }
    } else {
        let pred = normalize_sql_where_clause(cleaned);
        let candidate = format!("SELECT * FROM {target_sql} WHERE {pred}");
        parse_single_readonly_query_in(&candidate, dialect)?
    };

    let has_order_by = parsed_query.order_by.is_some();
    let has_user_limit = parsed_query.limit_clause.is_some() || parsed_query.fetch.is_some();

    let mut appended = false;
    if !has_order_by
        && let Some(ord) = cleaned_order
    {
        sql.push_str(" ORDER BY ");
        sql.push_str(ord);
        appended = true;
    }
    if !has_user_limit {
        sql.push_str(&format!(" LIMIT {fetch_limit} OFFSET {offset}"));
        appended = true;
    }
    // Appended clauses are raw caller text, so the assembled statement is validated again and
    // its rendering replaces it. Without an append, `sql` is already a verified rendering.
    if appended {
        sql = parse_single_readonly_query_in(&sql, dialect)?.1;
    }

    Ok(BuiltSqlBrowseQuery {
        sql,
        has_user_limit,
    })
}

fn find_top_level_char(s: &str, target: char) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut depth = 0usize;

    for (idx, ch) in s.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if in_single {
            if ch == '\\' {
                escape = true;
            } else if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '{' | '[' | '(' => depth += 1,
            '}' | ']' | ')' => depth = depth.saturating_sub(1),
            c if c == target && depth == 0 => positions.push(idx),
            _ => {}
        }
    }
    positions
}

fn normalize_relaxed_json_object(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(input.len() + 16);
    let mut i = 0;
    let mut expect_key = false;
    let mut stack: Vec<char> = Vec::new();

    while i < len {
        let ch = chars[i];
        match ch {
            '"' => {
                expect_key = false;
                out.push('"');
                i += 1;
                let mut esc = false;
                while i < len {
                    let c = chars[i];
                    out.push(c);
                    i += 1;
                    if esc {
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else if c == '"' {
                        break;
                    }
                }
            }
            '\'' => {
                expect_key = false;
                out.push('"');
                i += 1;
                let mut esc = false;
                while i < len {
                    let c = chars[i];
                    i += 1;
                    if esc {
                        esc = false;
                        match c {
                            '\'' => out.push('\''),
                            '"' => out.push_str("\\\""),
                            other => {
                                out.push('\\');
                                out.push(other);
                            }
                        }
                    } else if c == '\\' {
                        esc = true;
                    } else if c == '\'' {
                        break;
                    } else if c == '"' {
                        out.push_str("\\\"");
                    } else {
                        out.push(c);
                    }
                }
                out.push('"');
            }
            '{' => {
                out.push('{');
                stack.push('{');
                expect_key = true;
                i += 1;
            }
            '[' => {
                out.push('[');
                stack.push('[');
                expect_key = false;
                i += 1;
            }
            '}' | ']' => {
                out.push(ch);
                stack.pop();
                expect_key = false;
                i += 1;
            }
            ',' => {
                let mut j = i + 1;
                while j < len && chars[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && (chars[j] == '}' || chars[j] == ']') {
                    // Drop trailing comma before closing brace/bracket.
                    i += 1;
                } else {
                    out.push(',');
                    expect_key = stack.last() == Some(&'{');
                    i += 1;
                }
            }
            c if c.is_ascii_whitespace() => {
                out.push(c);
                i += 1;
            }
            c if expect_key
                && (c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '.' || c == '-') =>
            {
                let start = i;
                while i < len
                    && (chars[i].is_ascii_alphanumeric()
                        || chars[i] == '_'
                        || chars[i] == '$'
                        || chars[i] == '.'
                        || chars[i] == '-')
                {
                    i += 1;
                }
                let mut j = i;
                while j < len && chars[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && chars[j] == ':' {
                    out.push('"');
                    for &kc in &chars[start..i] {
                        out.push(kc);
                    }
                    out.push('"');
                    expect_key = false;
                } else {
                    for &kc in &chars[start..i] {
                        out.push(kc);
                    }
                }
            }
            _ => {
                if ch == ':' {
                    expect_key = false;
                }
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

/// Parses a MongoDB browse filter/sort document from strict JSON or relaxed syntax
/// such as `{ status: 'active' }`, `status: 'active'`, or `status = 'active'`.
pub fn parse_mongo_browse_filter(
    raw: &str,
    readonly: bool,
) -> Result<serde_json::Map<String, Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(serde_json::Map::new());
    }

    let value: Value = if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        v
    } else {
        let wrapped = if trimmed.starts_with('{') {
            trimmed.to_string()
        } else if !find_top_level_char(trimmed, ':').is_empty() {
            format!("{{{trimmed}}}")
        } else {
            let eq_positions = find_top_level_char(trimmed, '=');
            if eq_positions.len() == 1 {
                let eq_ix = eq_positions[0];
                let lhs = trimmed[..eq_ix]
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                let rhs = trimmed[eq_ix + 1..].trim();
                format!("{{\"{lhs}\": {rhs}}}")
            } else {
                trimmed.to_string()
            }
        };
        let normalized = normalize_relaxed_json_object(&wrapped);
        serde_json::from_str::<Value>(&normalized)
            .map_err(|err| QdxError::Query(format!("invalid MongoDB filter JSON: {err}")))?
    };

    let map = match value {
        Value::Object(map) => map,
        _ => {
            return Err(QdxError::Query(
                "MongoDB filter must be a JSON object (e.g. { \"status\": \"active\" })".into(),
            ));
        }
    };

    if readonly {
        ensure_mongo_js_free_map(&map)?;
    }

    Ok(map)
}

/// One lexical item reported by [`scan_sql_code`] for text outside string literals.
#[derive(Debug, Clone, Copy)]
enum SqlCodeItem {
    /// A single byte of statement text.
    Byte(u8),
    /// A comment introducer: `--`, `#`, `/*`, or a stray `*/`.
    Comment(&'static str),
    /// A string literal holding a backslash, reported where the dialect refuses one (see
    /// [`SqlLexicon::string_backslash_refusal`]).
    StringBackslash,
}

/// Byte that may continue an unquoted identifier (letters, digits, `_`, `$`, and non-ASCII).
fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || !byte.is_ascii()
}

/// First occurrence of `needle` in `haystack`.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// How [`scan_sql_code`] reads the tag of a dollar-quoted string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DollarTagReading {
    /// PostgreSQL: the tag ends at the first `$`, so it never contains one. `$a$b$` opens the
    /// string `$a$b$ ... $a$`, whose content begins with `b$`.
    Postgres,
    /// A permissive lexer: the tag runs on through `$`, so `$a$b$` opens with the tag `a$b`
    /// and the string ends only at a later `$a$b$`.
    Permissive,
}

/// Byte that may make up a dollar-quote tag, or continue it through `$` under a permissive
/// reading: letters, digits, `_`, and `$` itself.
fn is_dollar_tag_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

/// Walks `sql` and reports every byte outside string literals and comments as
/// [`SqlCodeItem::Byte`], and every comment introducer as [`SqlCodeItem::Comment`].
///
/// Skipped as non-code: single- and double-quoted text (`''` / `""` escape a quote),
/// dollar-quoted strings (`$$...$$`, `$tag$...$tag$`), line comments (`-- ... EOL`, and
/// `# ... EOL` where the dialect has it), and block comments (`/* ... */`). Where the dialect
/// requires it, `--` opens a comment only when a whitespace follows it (see
/// [`SqlLexicon::dash_dash_needs_space`]). `backslash_escapes` makes a backslash escape the
/// closing quote as well; see [`sql_paren_depth_in`] for why both settings are scanned and
/// [`ensure_no_backslash_quote_differential_in`] for what happens when they disagree.
/// `dollar_tag` decides which `$` closes the tag of a dollar-quoted string; every caller but
/// [`ensure_no_dollar_quote_tag_differential_in`] reads tags the way PostgreSQL does.
///
/// `lexicon` adds the other ways the dialect quotes a name: `` `name` `` like a string with a
/// doubled backtick for an escape, and `[name]` up to the first `]`. Without them a quote
/// inside such a name (`` `it's` ``) would open a string for this scan that the dialect never
/// opened, and whatever follows would slip past the bounds counted here.
fn scan_sql_code(
    sql: &str,
    backslash_escapes: bool,
    dollar_tag: DollarTagReading,
    lexicon: SqlLexicon,
    mut visit: impl FnMut(SqlCodeItem),
) {
    let bytes = sql.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        match byte {
            // A string literal, a quoted identifier, and a backtick-quoted identifier where
            // the dialect has them: all closed by the next same quote that neither a backslash
            // (under the escape reading) nor a doubled quote hides. A backslash inside a
            // string literal is reported for the dialects that refuse one; inside a name
            // it escapes nothing, so it is left alone.
            quote @ (b'\'' | b'"') => {
                let end = skip_quoted_text(bytes, i, quote, backslash_escapes);
                if lexicon.string_backslash_refusal.is_some()
                    && bytes
                        .get(i + 1..end.saturating_sub(1))
                        .is_some_and(|inner| inner.contains(&b'\\'))
                {
                    visit(SqlCodeItem::StringBackslash);
                }
                i = end;
            }
            b'`' if lexicon.backtick_identifiers => {
                i = skip_quoted_text(bytes, i, byte, backslash_escapes);
            }
            // Nothing escapes inside a bracket-quoted identifier: the first `]` closes it.
            b'[' if lexicon.bracket_identifiers => {
                i = find_bytes(&bytes[i + 1..], b"]")
                    .map_or(bytes.len(), |offset| i + 1 + offset + 1);
            }
            // A `$` that opens a token starts `$$...$$` / `$tag$...$tag$`; one that continues
            // an identifier (`a$b`) is an ordinary byte. Nothing inside a dollar-quoted string
            // is escaped. The tag is the run of tag bytes after the `$`, closed by a `$` within
            // that run: the first one for PostgreSQL, the last one for a permissive lexer.
            // Where the dialect has no dollar-quoted strings (SQLite reads `$name` as a
            // parameter), the `$` is an ordinary byte of the text.
            b'$' if lexicon.dollar_quoted_strings
                && !bytes
                    .get(i.wrapping_sub(1))
                    .is_some_and(|previous| is_identifier_byte(*previous)) =>
            {
                let run_end = bytes[i + 1..]
                    .iter()
                    .position(|candidate| !is_dollar_tag_byte(*candidate))
                    .map_or(bytes.len(), |offset| i + 1 + offset);
                let run = &bytes[i + 1..run_end];
                let tag_end = if run.first() == Some(&b'$') {
                    // `$$`: the tag is empty, and never starts with `$`, under either reading.
                    Some(i + 1)
                } else {
                    match dollar_tag {
                        DollarTagReading::Postgres => {
                            run.iter().position(|candidate| *candidate == b'$')
                        }
                        DollarTagReading::Permissive => {
                            run.iter().rposition(|candidate| *candidate == b'$')
                        }
                    }
                    .map(|offset| i + 1 + offset)
                };
                if let Some(tag_end) = tag_end {
                    let delimiter_len = tag_end - i + 1;
                    i = find_bytes(&bytes[tag_end + 1..], &bytes[i..=tag_end])
                        .map_or(bytes.len(), |offset| tag_end + 1 + offset + delimiter_len);
                } else {
                    visit(SqlCodeItem::Byte(byte));
                    i += 1;
                }
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                // Where the dialect requires it, a whitespace must follow the dashes: `--1`
                // is two minus signs there, and is counted like any other code. A `--` that
                // ends the text is read as a comment all the same: once a clause is spliced
                // into a statement, the whitespace after it would make it one.
                if !lexicon.dash_dash_needs_space
                    || bytes
                        .get(i + 2)
                        .is_none_or(|next| next.is_ascii_whitespace())
                {
                    visit(SqlCodeItem::Comment("--"));
                    i = line_end(bytes, i + 2);
                } else {
                    visit(SqlCodeItem::Byte(byte));
                    i += 1;
                }
            }
            // `#` comments out the rest of the line where the dialect has it.
            b'#' if lexicon.hash_comments => {
                visit(SqlCodeItem::Comment("#"));
                i = line_end(bytes, i + 1);
            }
            // Block comments end at the first `*/`: nesting them is not relied upon, so a
            // parser that ends the comment earlier can only ever surface more code, never less.
            // In MySQL/MariaDB, executable comments (`/*! ... */`) and optimizer hints
            // (`/*+ ... */`) are parsed as SQL by both sqlparser and the server, so emit their
            // body as code bytes so nested parens/operators cannot evade pre-parse bounds.
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                let marker = bytes.get(i + 2).copied();
                if lexicon.hash_comments && matches!(marker, Some(b'!' | b'+')) {
                    let end = find_bytes(&bytes[i + 3..], b"*/")
                        .map_or(bytes.len(), |offset| i + 3 + offset);
                    for &inner in &bytes[i + 3..end] {
                        visit(SqlCodeItem::Byte(inner));
                    }
                    i = (end + 2).min(bytes.len());
                } else {
                    visit(SqlCodeItem::Comment("/*"));
                    i = find_bytes(&bytes[i + 2..], b"*/")
                        .map_or(bytes.len(), |offset| i + 2 + offset + 2);
                }
            }
            b'*' if bytes.get(i + 1) == Some(&b'/') => {
                visit(SqlCodeItem::Comment("*/"));
                i += 2;
            }
            _ => {
                visit(SqlCodeItem::Byte(byte));
                i += 1;
            }
        }
    }
}

/// Index just past the line comment that starts at `from` in `bytes`: the end of the text,
/// or just past the next newline.
fn line_end(bytes: &[u8], from: usize) -> usize {
    bytes[from..]
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(bytes.len(), |offset| from + offset + 1)
}

/// Index just past the quoted text that opens with `quote` at `open` in `bytes`: the next
/// `quote` closes it unless it is escaped by a backslash (when `backslash_escapes`) or doubled.
/// An unterminated quote runs to the end of the text; the parser reports that.
fn skip_quoted_text(bytes: &[u8], open: usize, quote: u8, backslash_escapes: bool) -> usize {
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if backslash_escapes => i += 2,
            current if current == quote => {
                if bytes.get(i + 1) == Some(&quote) {
                    i += 2;
                } else {
                    return i + 1;
                }
            }
            _ => i += 1,
        }
    }
    bytes.len()
}

/// Code bytes [`scan_sql_code`] reports for `sql` under one backslash reading and one
/// dollar-quote tag reading: everything outside string literals and comments, whitespace
/// included.
fn sql_code_bytes_in(
    sql: &str,
    backslash_escapes: bool,
    dollar_tag: DollarTagReading,
    lexicon: SqlLexicon,
) -> Vec<u8> {
    let mut code = Vec::with_capacity(sql.len());
    scan_sql_code(sql, backslash_escapes, dollar_tag, lexicon, |item| {
        if let SqlCodeItem::Byte(byte) = item {
            code.push(byte);
        }
    });
    code
}

/// The PostgreSQL-only form, kept for the tests that exercise these directly.
#[cfg(test)]
/// [`sql_code_bytes_in`] with the lexicon of PostgreSQL.
fn sql_code_bytes(sql: &str, backslash_escapes: bool, dollar_tag: DollarTagReading) -> Vec<u8> {
    sql_code_bytes_in(
        sql,
        backslash_escapes,
        dollar_tag,
        SqlDialect::Postgres.lexicon(),
    )
}

/// Fails closed on a quoted literal that the two backslash readings lex differently.
///
/// In a plain `'...'` literal PostgreSQL treats a backslash as an ordinary character while
/// `standard_conforming_strings = on` (the default since 9.1), so `'a\'` is the two-character
/// string `a\` and whatever follows is code. A lexer that honours backslash escapes reads that
/// quote as escaped and the same text as one long literal. The policy checks run on one reading
/// while PostgreSQL executes the other, so `'a\' OR pg_sleep(1) --'` could keep a call away from
/// the readonly allow-list and, wherever raw text reaches the server, run it. Rather than guess
/// which reading the parser applies, both are scanned: whenever they disagree on which bytes
/// are code, the text is refused under every policy, on input and on rendered SQL alike.
///
/// Equal code bytes mean neither reading hides code from the other, so what remains are string
/// *values*, comment markers in spans that hold no code, and a literal the escape reading leaves
/// unterminated; those are left to the parser. The scanner does not model the explicit escape
/// string prefix, so `E'a\'b'`, unambiguous to PostgreSQL, is refused here too: doubling the
/// quote (`E'a''b'`) is accepted.
///
/// The same refusal guards every dialect, although only PostgreSQL has the two readings: its
/// parser and SQLite's both take a backslash in a literal at face value, so text where the two
/// readings disagree is at best ambiguous to the one that will run it.
///
/// MySQL, MariaDB and DuckDB are the cases with the readings reversed. The MySQL parser
/// honours a backslash escape, as the server does while `NO_BACKSLASH_ESCAPES` is off, and the
/// server stops doing so the moment that mode is set: what a backslash means there is decided
/// by a setting qdx cannot see. DuckDB always reads a backslash as an escape, and its parser
/// here never does: the two would not even agree on what the literal says. So for those
/// dialects (see [`SqlLexicon::string_backslash_refusal`]) a backslash anywhere inside a
/// string literal is refused as well, under every policy: the rendering would carry it into
/// the statement that runs, and the engine could read it differently than the parser did.
/// `CHAR(92)` / `chr(92)` and `CONCAT()` write the character with no ambiguity.
fn ensure_no_backslash_quote_differential_in(sql: &str, lexicon: SqlLexicon) -> Result<()> {
    if sql_code_bytes_in(sql, true, DollarTagReading::Postgres, lexicon)
        != sql_code_bytes_in(sql, false, DollarTagReading::Postgres, lexicon)
    {
        return Err(backslash_quote_differential_error(lexicon));
    }
    let Some(reason) = lexicon.string_backslash_refusal else {
        return Ok(());
    };
    let mut backslash = false;
    scan_sql_code(sql, true, DollarTagReading::Postgres, lexicon, |item| {
        backslash |= matches!(item, SqlCodeItem::StringBackslash);
    });
    if backslash {
        return Err(QdxError::ReadOnlyViolation(format!(
            "SQL contains a backslash inside a string literal: {reason}"
        )));
    }
    Ok(())
}

/// The refusal for text whose two backslash readings disagree on what is code.
fn backslash_quote_differential_error(lexicon: SqlLexicon) -> QdxError {
    QdxError::ReadOnlyViolation(format!(
        "SQL contains a backslash-quote sequence (\\') inside a quoted literal that the SQL \
         parser and {} could lex differently; escape the quote by doubling it ('') instead",
        lexicon.reader
    ))
}

/// The PostgreSQL-only form, kept for the tests that exercise these directly.
#[cfg(test)]
/// [`ensure_no_backslash_quote_differential_in`] with the lexicon of PostgreSQL.
fn ensure_no_backslash_quote_differential(sql: &str) -> Result<()> {
    ensure_no_backslash_quote_differential_in(sql, SqlDialect::Postgres.lexicon())
}

/// Fails closed on a dollar-quoted string whose opening tag two lexers could read differently.
///
/// PostgreSQL ends a dollar-quote tag at the first `$`, so `$a$b$` opens the string
/// `$a$b$ ... $a$` and its content begins with `b$`. A more permissive lexer may read the tag
/// `a$b` instead and end the string only at a later `$a$b$`. For
/// `SELECT $a$b$ $a$ , pg_sleep(1), $a$ $a$b$` the permissive reading is one harmless string
/// literal, while PostgreSQL evaluates `pg_sleep(1)` as code. Whichever way the parser reads
/// it, the policy checks and the server would not agree on which bytes are code, so, as with
/// the backslash-quote differential, both readings are scanned and the text is refused under
/// every policy, on input and on rendered SQL alike, whenever they disagree on the code bytes.
///
/// `$$...$$` is read the same way by both (a tag never starts with `$`), and so is a tagged
/// string whose content does not open with tag bytes followed by `$`. A tagged string that
/// does (`$tag$hello$tag$, 1`) is refused as well, since the readings disagree on where the
/// string ends: leading its content with any other character, or using `$$`, is unambiguous.
///
/// Under a lexicon without dollar-quoted strings the two readings are the same scan, so the
/// check passes trivially: there is no tag for two lexers to split.
fn ensure_no_dollar_quote_tag_differential_in(sql: &str, lexicon: SqlLexicon) -> Result<()> {
    for backslash_escapes in [true, false] {
        let postgres =
            sql_code_bytes_in(sql, backslash_escapes, DollarTagReading::Postgres, lexicon);
        if postgres
            != sql_code_bytes_in(
                sql,
                backslash_escapes,
                DollarTagReading::Permissive,
                lexicon,
            )
        {
            return Err(QdxError::ReadOnlyViolation(
                "SQL contains a dollar-quoted string whose tag the SQL parser and PostgreSQL \
                 could lex differently: a `$` right after the opening `$tag$` may read as part \
                 of the tag; write the string as `$$...$$` or start its content with a \
                 non-identifier character such as a space"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// The PostgreSQL-only form, kept for the tests that exercise these directly.
#[cfg(test)]
/// [`ensure_no_dollar_quote_tag_differential_in`] with the lexicon of PostgreSQL.
fn ensure_no_dollar_quote_tag_differential(sql: &str) -> Result<()> {
    ensure_no_dollar_quote_tag_differential_in(sql, SqlDialect::Postgres.lexicon())
}

/// Deepest `(`/`[` nesting in `sql`, ignoring brackets inside strings and comments.
///
/// sqlparser applies backslash escapes to quoted text in a dialect-specific way, and guessing
/// wrong would let a crafted literal hide nesting from the scan. Both readings are therefore
/// scanned and the deeper result wins: whichever way the parser lexes, the matching scan is
/// exact and the other one can only count more nesting, never less.
fn sql_paren_depth_in(sql: &str, lexicon: SqlLexicon) -> usize {
    let mut deepest = 0;
    for backslash_escapes in [true, false] {
        let mut depth = 0usize;
        scan_sql_code(
            sql,
            backslash_escapes,
            DollarTagReading::Postgres,
            lexicon,
            |item| match item {
                SqlCodeItem::Byte(b'(' | b'[' | b'{') => {
                    depth += 1;
                    deepest = deepest.max(depth);
                }
                SqlCodeItem::Byte(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                _ => {}
            },
        );
    }
    deepest
}

/// Keyword operators counted by [`count_sql_operator_tokens_in`]: matched ASCII-case-insensitively
/// as whole words, so `android`, `is_active`, and the quoted column `"and"` are not operators.
///
/// Every keyword that is an operator is listed, not only the boolean ones: the postfix
/// `COLLATE`, the set operators, and the `CASE` / `CAST` expression forms each nest one AST
/// level per keyword without opening a bracket. Those are reserved words in PostgreSQL, so
/// counting them never misreads a column name. `RLIKE`, `REGEXP`, `XOR`, `DIV`, and `MOD` are
/// not PostgreSQL operators at all, but the parser accepts them as binary operators and nests
/// one level per occurrence, so a flat chain of them must be bounded before parsing just the
/// same; counting them can only over-count an unquoted column that happens to carry such a
/// name, which is the safe direction.
const SQL_KEYWORD_OPERATORS: &[&str] = &[
    "AND", "OR", "NOT", "LIKE", "ILIKE", "IN", "IS", "BETWEEN", "SIMILAR", "ISNULL", "NOTNULL",
    "OVERLAPS", "COLLATE", "UNION", "INTERSECT", "EXCEPT", "CASE", "CAST", "RLIKE", "REGEXP",
    "XOR", "DIV", "MOD", "LAMBDA",
];

/// [`SQL_KEYWORD_OPERATORS`] plus the operators that are keywords in SQLite only: `GLOB` and
/// `MATCH` nest a chain of comparisons exactly like `LIKE` does.
const SQLITE_KEYWORD_OPERATORS: &[&str] = &[
    "AND",
    "OR",
    "NOT",
    "LIKE",
    "ILIKE",
    "IN",
    "IS",
    "BETWEEN",
    "SIMILAR",
    "ISNULL",
    "NOTNULL",
    "OVERLAPS",
    "COLLATE",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "CASE",
    "CAST",
    "RLIKE",
    "REGEXP",
    "XOR",
    "DIV",
    "MOD",
    "GLOB",
    "MATCH",
];

/// [`SQL_KEYWORD_OPERATORS`] plus the operators that are keywords in MySQL and MariaDB only:
/// `BINARY` converts its operand before a comparison, `a SOUNDS LIKE b` compares sounds, and
/// `a MEMBER OF (b)` tests membership, each nesting its operands a level like `LIKE` does.
const MYSQL_KEYWORD_OPERATORS: &[&str] = &[
    "AND",
    "OR",
    "NOT",
    "LIKE",
    "ILIKE",
    "IN",
    "IS",
    "BETWEEN",
    "SIMILAR",
    "ISNULL",
    "NOTNULL",
    "OVERLAPS",
    "COLLATE",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "CASE",
    "CAST",
    "RLIKE",
    "REGEXP",
    "XOR",
    "DIV",
    "MOD",
    "BINARY",
    "SOUNDS",
    "MEMBER",
];

/// Operator tokens in `sql` outside string literals and comments, scanned under both backslash
/// readings like [`sql_paren_depth_in`]; the higher count wins, so the limit holds whichever way
/// the parser lexes.
fn count_sql_operator_tokens_in(sql: &str, lexicon: SqlLexicon) -> usize {
    let mut most = 0;
    for backslash_escapes in [true, false] {
        most = most.max(count_operator_tokens(
            &sql_code_bytes_in(sql, backslash_escapes, DollarTagReading::Postgres, lexicon),
            lexicon.keyword_operators,
        ));
    }
    most
}

/// The PostgreSQL-only form, kept for the tests that exercise these directly.
#[cfg(test)]
/// [`count_sql_operator_tokens_in`] with the lexicon of PostgreSQL.
fn count_sql_operator_tokens(sql: &str) -> usize {
    count_sql_operator_tokens_in(sql, SqlDialect::Postgres.lexicon())
}

/// The two-character operator (`||`, `<>`, `!=`, `<=`, `>=`, `::`) that starts `code`, if any.
fn two_character_operator(code: &[u8]) -> Option<&'static [u8]> {
    const OPERATORS: [&[u8]; 6] = [b"||", b"<>", b"!=", b"<=", b">=", b"::"];
    OPERATORS
        .iter()
        .copied()
        .find(|operator| code.starts_with(operator))
}

/// Length of the identifier-like word at the start of `code`.
fn word_len(code: &[u8]) -> usize {
    code.iter()
        .position(|byte| !is_identifier_byte(*byte))
        .unwrap_or(code.len())
}

/// True when `word` (one identifier-like word) is one of the `operators` of the dialect
/// ([`SQL_KEYWORD_OPERATORS`] or [`SQLITE_KEYWORD_OPERATORS`]).
fn is_keyword_operator(word: &[u8], operators: &'static [&'static str]) -> bool {
    operators
        .iter()
        .any(|keyword| word.eq_ignore_ascii_case(keyword.as_bytes()))
}

/// Length of the postfix operator `AT TIME ZONE` at the start of `code`, which must already
/// begin with the word `AT`. `None` unless the words `TIME` and then `ZONE` follow, each after
/// whitespace: on their own, `at`, `time`, and `zone` are ordinary column names.
fn at_time_zone_len(code: &[u8]) -> Option<usize> {
    let mut offset = word_len(code);
    for expected in ["TIME", "ZONE"] {
        offset += code[offset..]
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())?;
        let len = word_len(&code[offset..]);
        if !code[offset..offset + len].eq_ignore_ascii_case(expected.as_bytes()) {
            return None;
        }
        offset += len;
    }
    Some(offset)
}

/// Operator tokens among the code bytes [`scan_sql_code`] reports: symbol operators matched
/// longest-first (`<>` and `||` are one token each) and keyword operators matched as whole
/// identifier-like words. Every symbol PostgreSQL uses as an operator is counted, including the
/// bitwise, regex, and JSON ones (`|`, `&`, `#`, `~`, `?`, `@`, `!`), so no operator chain
/// reaches the parser unbounded; multi-symbol operators such as `->>` count once per symbol.
/// The keyword operators are those of the dialect (`operators`).
fn count_operator_tokens(code: &[u8], operators: &'static [&'static str]) -> usize {
    const ONE_CHARACTER: &[u8] = b"+-*/%^=<>|&~?@!#";

    let mut count = 0;
    let mut i = 0;
    while i < code.len() {
        let rest = &code[i..];
        if let Some(operator) = two_character_operator(rest) {
            count += 1;
            i += operator.len();
        } else if ONE_CHARACTER.contains(&rest[0]) {
            count += 1;
            i += 1;
        } else if is_identifier_byte(rest[0]) {
            let len = word_len(rest);
            if is_keyword_operator(&rest[..len], operators) {
                count += 1;
                i += len;
            } else if rest[..len].eq_ignore_ascii_case(b"AT")
                && let Some(len) = at_time_zone_len(rest)
            {
                count += 1;
                i += len;
            } else {
                i += len;
            }
        } else {
            i += 1;
        }
    }
    count
}

/// First comment introducer (`--`, `/*`, or a stray `*/`) in `sql` outside string literals,
/// scanned under both backslash readings like [`sql_paren_depth_in`] so a comment can never hide
/// behind a lexing difference.
fn find_sql_comment_in(sql: &str, lexicon: SqlLexicon) -> Option<&'static str> {
    let mut comment = None;
    for backslash_escapes in [true, false] {
        scan_sql_code(
            sql,
            backslash_escapes,
            DollarTagReading::Postgres,
            lexicon,
            |item| {
                if let SqlCodeItem::Comment(token) = item {
                    comment = comment.or(Some(token));
                }
            },
        );
    }
    comment
}

/// The first word of `sql` outside strings and comments that is a hexadecimal integer literal
/// (`0x1F`, `0Xff`), for dialects where it is one. Only a word that *starts* with `0x` counts:
/// `a0x1F` is a name, `X'1F'` a blob literal, and `x0f1` a name as well.
fn find_hex_integer_literal(sql: &str, lexicon: SqlLexicon) -> Option<String> {
    for backslash_escapes in [true, false] {
        let code = sql_code_bytes_in(sql, backslash_escapes, DollarTagReading::Postgres, lexicon);
        if let Some(word) = hex_integer_word(&code) {
            return Some(word);
        }
    }
    None
}

/// The first identifier-like word of `code` that starts with `0x` and has more bytes after it.
fn hex_integer_word(code: &[u8]) -> Option<String> {
    let mut i = 0;
    while i < code.len() {
        if !is_identifier_byte(code[i]) {
            i += 1;
            continue;
        }
        let len = word_len(&code[i..]);
        let word = &code[i..i + len];
        if len > 2 && word[0] == b'0' && (word[1] == b'x' || word[1] == b'X') {
            return Some(String::from_utf8_lossy(word).into_owned());
        }
        i += len;
    }
    None
}

/// Rejects SQL text that is too large, too deeply nested, or too dense with operators for the
/// recursive descent parser and for dropping the AST it builds. Runs before every
/// `Parser::parse_sql` call: the readonly walker's depth limit only applies once the parse has
/// already happened. The text is read as PostgreSQL reads it; see
/// [`check_sql_input_limits_for_driver`] for the other SQL dialects.
pub fn check_sql_input_limits(sql: &str) -> Result<()> {
    check_sql_input_limits_in(sql, SqlDialect::Postgres)
}

/// [`check_sql_input_limits`] for the SQL dialect `driver` speaks.
pub fn check_sql_input_limits_for_driver(driver: DriverKind, sql: &str) -> Result<()> {
    check_sql_input_limits_in(sql, SqlDialect::for_driver(driver)?)
}

fn check_sql_input_limits_in(sql: &str, dialect: SqlDialect) -> Result<()> {
    if sql.len() > MAX_SQL_INPUT_BYTES {
        return Err(QdxError::Query(format!(
            "SQL query exceeds the input limit of {MAX_SQL_INPUT_BYTES} bytes (found {})",
            sql.len()
        )));
    }
    let lexicon = dialect.lexicon();
    let depth = sql_paren_depth_in(sql, lexicon);
    if depth > MAX_SQL_PAREN_DEPTH {
        return Err(QdxError::Query(format!(
            "SQL query nesting exceeds the limit of {MAX_SQL_PAREN_DEPTH} levels (found {depth})"
        )));
    }
    let operators = count_sql_operator_tokens_in(sql, lexicon);
    if operators > MAX_SQL_OPERATOR_TOKENS {
        return Err(QdxError::Query(format!(
            "SQL query exceeds the operator limit of {MAX_SQL_OPERATOR_TOKENS} tokens (found \
             {operators})"
        )));
    }
    if dialect.hex_integers_are_numbers()
        && let Some(literal) = find_hex_integer_literal(sql, lexicon)
    {
        return Err(QdxError::Query(format!(
            "hexadecimal integer literal '{literal}' cannot be validated for SQLite (the SQL \
             parser would read it as a blob); write the number in decimal"
        )));
    }
    Ok(())
}

/// Parses SQL into statements and enforces [`ExecutionPolicy::readonly`].
///
/// Returns individual SQL statement strings ready for execution. Each one is the `Display`
/// rendering of the validated AST, re-verified by parsing it back: the rendered text, not the
/// input, is what runs, so it must re-parse to exactly the validated statement. Both the input
/// and every rendering are additionally refused when the two backslash readings of a string
/// literal disagree (see [`ensure_no_backslash_quote_differential_in`]) and when a dollar-quote
/// tag could be read two ways (see [`ensure_no_dollar_quote_tag_differential_in`]).
///
/// The SQL is read as PostgreSQL; see [`validate_sql_statements_for_driver`] for the other
/// SQL dialects.
pub fn validate_sql_statements(sql: &str, policy: &ExecutionPolicy) -> Result<Vec<String>> {
    validate_sql_statements_in(sql, policy, SqlDialect::Postgres)
}

/// [`validate_sql_statements`] for the SQL dialect `driver` speaks: the statement is parsed
/// with that grammar, the readonly rules of that dialect apply, and the rendering handed back
/// is the text that grammar round-trips. A driver that is not SQL is an error rather than a
/// statement validated against somebody else's grammar.
pub fn validate_sql_statements_for_driver(
    driver: DriverKind,
    sql: &str,
    policy: &ExecutionPolicy,
) -> Result<Vec<String>> {
    validate_sql_statements_in(sql, policy, SqlDialect::for_driver(driver)?)
}

fn validate_sql_statements_in(
    sql: &str,
    policy: &ExecutionPolicy,
    dialect: SqlDialect,
) -> Result<Vec<String>> {
    let lexicon = dialect.lexicon();
    // Checked on the raw input: whitespace is trimmed only afterwards, so padding cannot keep an
    // oversized query under the byte cap.
    check_sql_input_limits_in(sql, dialect)?;
    ensure_no_backslash_quote_differential_in(sql, lexicon)?;
    ensure_no_dollar_quote_tag_differential_in(sql, lexicon)?;
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(QdxError::Query("SQL query must not be empty".into()));
    }

    let statements = Parser::parse_sql(&*dialect.parser(), trimmed)
        .map_err(|err| QdxError::Query(err.to_string()))?;

    if statements.is_empty() {
        return Err(QdxError::Query("SQL query contains no statements".into()));
    }

    if policy.readonly {
        if statements.len() > MAX_READONLY_STATEMENTS {
            return Err(QdxError::ReadOnlyViolation(format!(
                "readonly mode permits at most {MAX_READONLY_STATEMENTS} statements per query (found {})",
                statements.len()
            )));
        }
        for stmt in &statements {
            ensure_sql_statement_readonly_in(stmt, dialect)?;
        }
    } else {
        // No readonly rules apply, but the AST must still be depth-bounded before each
        // statement is re-rendered with `Display` below: that is a recursive walk too.
        for stmt in &statements {
            ensure_statement_depth_bounded(stmt, dialect)?;
        }
    }

    let mut rendered = Vec::with_capacity(statements.len());
    for stmt in &statements {
        let text = stmt.to_string();
        // The re-verification also runs the backslash-quote differential check on `text`.
        ensure_rendered_statement_matches_in(stmt, &text, policy.readonly, dialect)?;
        rendered.push(text);
    }
    // Under every policy, refuse DuckDB host-access / extension-loading statements
    // (INSTALL, LOAD, ATTACH, DETACH, COPY, CREATE SECRET, external-access SET).
    if dialect == SqlDialect::DuckDb {
        for (stmt, text) in statements.iter().zip(rendered.iter()) {
            ensure_duckdb_statement_safe(stmt, text)?;
        }
    }
    // Under a read-write policy the walker above visits a query only. Check both the rendered
    // SQL (forbidden functions, INTO OUTFILE / FROM INFILE) and ClickHouse table engines /
    // dictionary sources so `ENGINE = Executable`, `Kafka`, `URL`, `S3`, and `INSERT ... SELECT
    // FROM s3(...)` are refused under every policy.
    if dialect == SqlDialect::ClickHouse {
        for text in &rendered {
            ensure_clickhouse_statement_safe(text)?;
        }
    }
    // Under every policy, refuse SQLite ATTACH, DETACH, and VACUUM ... INTO so a write key
    // cannot read or write files outside the profile's single database file.
    if dialect == SqlDialect::Sqlite {
        for text in &rendered {
            ensure_sqlite_statement_safe(text)?;
        }
    }
    // Under every policy, refuse PostgreSQL COPY (file/program access on the database host).
    if dialect == SqlDialect::Postgres {
        for (stmt, text) in statements.iter().zip(rendered.iter()) {
            ensure_postgres_statement_safe(stmt, text)?;
        }
    }
    // Under every policy, refuse MySQL SELECT ... INTO OUTFILE / DUMPFILE.
    if dialect == SqlDialect::Mysql {
        for text in &rendered {
            ensure_mysql_statement_safe(text)?;
        }
    }
    Ok(rendered)
}

fn is_forbidden_postgres_function(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "dblink"
        || lower.starts_with("dblink_")
        || lower.contains("_fdw_")
        || matches!(
            lower.as_str(),
            "pg_read_file"
                | "pg_read_binary_file"
                | "pg_ls_dir"
                | "pg_ls_logdir"
                | "pg_ls_waldir"
                | "pg_ls_tmpdir"
                | "pg_ls_archive_statusdir"
                | "pg_stat_file"
                | "lo_import"
                | "lo_export"
                | "pg_execute_server_program"
        )
}

fn ensure_postgres_statement_safe(stmt: &Statement, rendered: &str) -> Result<()> {
    let words: Vec<String> = rendered
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .take(5)
        .map(str::to_ascii_uppercase)
        .collect();
    if matches!(stmt, Statement::Copy { .. })
        || words.first().map(String::as_str) == Some("COPY")
    {
        return Err(QdxError::ReadOnlyViolation(
            "PostgreSQL COPY is not permitted because it accesses files or programs on the database host"
                .into(),
        ));
    }
    if (words.first().map(String::as_str) == Some("CREATE")
        && matches!(
            words.get(1).map(String::as_str),
            Some("FOREIGN" | "SERVER" | "USER")
        )
        && (words.get(1).map(String::as_str) == Some("SERVER")
            || (words.get(1).map(String::as_str) == Some("FOREIGN")
                && matches!(words.get(2).map(String::as_str), Some("DATA" | "TABLE")))
            || (words.get(1).map(String::as_str) == Some("USER")
                && words.get(2).map(String::as_str) == Some("MAPPING"))))
        || (words.first().map(String::as_str) == Some("IMPORT")
            && words.get(1).map(String::as_str) == Some("FOREIGN")
            && words.get(2).map(String::as_str) == Some("SCHEMA"))
    {
        return Err(QdxError::ReadOnlyViolation(
            "PostgreSQL foreign-data-wrapper DDL is not permitted".into(),
        ));
    }
    if let Some(name) = called_function_names(rendered)
        .into_iter()
        .find(|name| is_forbidden_postgres_function(name))
    {
        return Err(QdxError::ReadOnlyViolation(format!(
            "PostgreSQL function '{name}' is not permitted because it crosses database or host boundaries"
        )));
    }
    Ok(())
}

fn ensure_sqlite_statement_safe(rendered: &str) -> Result<()> {
    let words: Vec<String> = rendered
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .take(8)
        .map(|w| w.to_ascii_uppercase())
        .collect();
    if let Some(first) = words.first().map(String::as_str) {
        if matches!(first, "ATTACH" | "DETACH") {
            return Err(QdxError::ReadOnlyViolation(format!(
                "SQLite statement '{first}' is not permitted because it accesses files outside the profile database"
            )));
        }
        if first == "VACUUM" && words.iter().any(|w| w == "INTO") {
            return Err(QdxError::ReadOnlyViolation(
                "SQLite VACUUM INTO is not permitted because it writes files outside the profile database"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn ensure_mysql_statement_safe(rendered: &str) -> Result<()> {
    let mut code = Vec::with_capacity(rendered.len());
    scan_sql_code(
        rendered,
        true,
        DollarTagReading::Postgres,
        SqlDialect::Mysql.lexicon(),
        |item| {
            if let SqlCodeItem::Byte(b) = item {
                code.push(b);
            } else {
                code.push(b' ');
            }
        },
    );
    let upper = String::from_utf8_lossy(&code).to_ascii_uppercase();
    let words: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .collect();
    if words
        .windows(2)
        .any(|w| w[0] == "INTO" && (w[1] == "OUTFILE" || w[1] == "DUMPFILE"))
    {
        return Err(QdxError::ReadOnlyViolation(
            "MySQL INTO OUTFILE / DUMPFILE is not permitted because it writes files on the database host"
                .into(),
        ));
    }
    Ok(())
}

/// DuckDB file-reading / network / configuration functions refused under every policy
/// (readonly and read-write), so a remote API key cannot read host files or probe external
/// services even with `allow_write = true`.
fn is_forbidden_duckdb_function(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "glob"
            | "sniff_csv"
            | "duckdb_secrets"
            | "which_secret"
            | "current_setting"
            | "set_setting"
            | "getenv"
            | "temp_directory"
            | "csv_scan"
            | "json_scan"
            | "sqlite_scan"
            | "postgres_scan"
            | "mysql_scan"
            | "http_get"
            | "iceberg_scan"
            | "delta_scan"
            | "parquet_scan"
            | "parquet_metadata"
            | "parquet_schema"
            | "parquet_file_metadata"
    ) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "read_",
        "parquet_",
        "iceberg_",
        "delta_",
        "http_",
        "s3_",
        "azure_",
        "gcs_",
        "copy_",
        "load_",
        "install_",
        "enable_",
        "disable_",
        "pragma_",
    ];
    const SUFFIXES: &[&str] = &["_scan", "_attach", "_query", "_metadata"];
    PREFIXES.iter().any(|p| lower.starts_with(p))
        || SUFFIXES.iter().any(|s| lower.ends_with(s))
}

/// DuckDB settings that enable extension loading, change resource bounds, or allow arbitrary
/// host filesystem / network access.
const DUCKDB_FORBIDDEN_SETTINGS: &[&str] = &[
    "enable_external_access",
    "disabled_filesystems",
    "allow_unsigned_extensions",
    "allow_community_extensions",
    "extension_directory",
    "custom_extension_repository",
    "autoinstall_known_extensions",
    "autoload_known_extensions",
    "memory_limit",
    "threads",
    "max_temp_directory_size",
    "temp_directory",
];

/// Refuses DuckDB statements that load extensions or access the host outside the profile file.
fn ensure_duckdb_statement_safe(stmt: &Statement, rendered: &str) -> Result<()> {
    let blocked_msg = |what: &str| {
        Err(QdxError::ReadOnlyViolation(format!(
            "DuckDB statement '{what}' is not permitted because it accesses the host filesystem or loads extensions"
        )))
    };

    match stmt {
        Statement::Install { .. } => return blocked_msg("INSTALL"),
        Statement::Load { .. } => return blocked_msg("LOAD"),
        Statement::AttachDuckDBDatabase { .. } => return blocked_msg("ATTACH"),
        Statement::DetachDuckDBDatabase { .. } => return blocked_msg("DETACH"),
        Statement::Copy { .. } => return blocked_msg("COPY"),
        Statement::Set(set) => {
            if let sqlparser::ast::Set::SingleAssignment { variable, .. } = set {
                let name = variable.to_string().to_ascii_lowercase();
                if DUCKDB_FORBIDDEN_SETTINGS
                    .iter()
                    .any(|forbidden| name == *forbidden)
                {
                    return blocked_msg(&format!("SET {name}"));
                }
            }
        }
        _ => {}
    }

    // Fallback keyword scan on rendered SQL catches forms `sqlparser` parses generically
    // (such as `CREATE SECRET` or `FORCE INSTALL`).
    let words: Vec<String> = rendered
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .take(4)
        .map(|w| w.to_ascii_uppercase())
        .collect();
    if let Some(first) = words.first().map(String::as_str) {
        if matches!(first, "INSTALL" | "LOAD" | "ATTACH" | "DETACH" | "COPY") {
            return blocked_msg(first);
        }
        if first == "FORCE" && words.get(1).is_some_and(|w| w == "INSTALL") {
            return blocked_msg("FORCE INSTALL");
        }
        if first == "CREATE"
            && (words.get(1).is_some_and(|w| w == "SECRET")
                || (words.get(1).is_some_and(|w| w == "OR")
                    && words.get(2).is_some_and(|w| w == "REPLACE")
                    && words.get(3).is_some_and(|w| w == "SECRET")))
        {
            return blocked_msg("CREATE SECRET");
        }
        if first == "SET" || first == "PRAGMA"
            && words
                .iter()
                .skip(1)
                .take(2)
                .any(|w| DUCKDB_FORBIDDEN_SETTINGS.contains(&w.to_ascii_lowercase().as_str()))
        {
            if first == "PRAGMA" {
                return blocked_msg("PRAGMA external access");
            }
            if words
                .iter()
                .skip(1)
                .take(2)
                .any(|w| DUCKDB_FORBIDDEN_SETTINGS.contains(&w.to_ascii_lowercase().as_str()))
            {
                return blocked_msg("SET external access");
            }
        }
    }
    if let Some(name) = called_function_names(rendered)
        .into_iter()
        .find(|name| is_forbidden_duckdb_function(name))
    {
        return Err(QdxError::ReadOnlyViolation(format!(
            "DuckDB function '{name}' is not permitted because it accesses the host filesystem or network"
        )));
    }
    Ok(())
}

/// Purely local ClickHouse table engines allowed under read-write policies.
/// External/executable engines (`Executable`, `ExecutablePool`, `URL`, `S3`, `Kafka`,
/// `RabbitMQ`, `MySQL`, `PostgreSQL`, `MongoDB`, `Redis`, `ODBC`, `JDBC`, `File`, `Remote`,
/// etc.) are refused under every policy.
const CLICKHOUSE_ALLOWED_ENGINES: &[&str] = &[
    "memory",
    "tinylog",
    "stripelog",
    "log",
    "mergetree",
    "replacingmergetree",
    "summingmergetree",
    "aggregatingmergetree",
    "collapsingmergetree",
    "versionedcollapsingmergetree",
    "graphitemergetree",
    "null",
    "set",
    "join",
    "buffer",
    "view",
    "materializedview",
];

fn ensure_clickhouse_statement_safe(rendered: &str) -> Result<()> {
    if let Some(name) = called_function_names(rendered)
        .into_iter()
        .find(|name| is_forbidden_clickhouse_function(name))
    {
        return Err(forbidden_function_error(&name));
    }

    let code_bytes = sql_code_bytes_in(rendered, true, DollarTagReading::Postgres, SqlDialect::ClickHouse.lexicon());
    let code = String::from_utf8_lossy(&code_bytes);
    let upper = code.to_ascii_uppercase();

    if upper.contains("INTO OUTFILE") || upper.contains("FROM INFILE") {
        return Err(QdxError::ReadOnlyViolation(
            "ClickHouse INTO OUTFILE / FROM INFILE is not permitted".into(),
        ));
    }

    // Refuse CREATE DICTIONARY with external/executable SOURCE(...)
    if upper.contains("CREATE ") && upper.contains("DICTIONARY ") && upper.contains("SOURCE(") {
        return Err(QdxError::ReadOnlyViolation(
            "ClickHouse CREATE DICTIONARY with external SOURCE() is not permitted".into(),
        ));
    }
    if upper.contains("CREATE ") && upper.contains("DICTIONARY ") && upper.contains("SOURCE (") {
        return Err(QdxError::ReadOnlyViolation(
            "ClickHouse CREATE DICTIONARY with external SOURCE() is not permitted".into(),
        ));
    }

    // Strict allow-list on `ENGINE = <name>` (and `ENGINE <name>` on CREATE/ATTACH).
    // Fail closed when the engine name is quoted, parenthesised, or otherwise non-bare.
    let leading_word = upper
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .find(|w| !w.is_empty());
    let is_ddl = matches!(leading_word, Some("CREATE" | "ATTACH"));
    let mut offset = 0usize;
    while let Some(rel) = upper[offset..].find("ENGINE") {
        let pos = offset + rel;
        let prev_is_ident = upper[..pos]
            .bytes()
            .next_back()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
        let after_pos = pos + "ENGINE".len();
        let next_is_ident = upper[after_pos..]
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_');
        offset = after_pos;
        if prev_is_ident || next_is_ident {
            continue;
        }
        let trimmed = upper[after_pos..].trim_start();
        let eng_start = if let Some(after_eq) = trimmed.strip_prefix('=') {
            Some(after_eq.trim_start())
        } else if is_ddl {
            Some(trimmed)
        } else {
            None
        };
        if let Some(eng_start) = eng_start {
            let eng_len = eng_start
                .bytes()
                .position(|b| !b.is_ascii_alphanumeric() && b != b'_')
                .unwrap_or(eng_start.len());
            if eng_len == 0 {
                return Err(QdxError::ReadOnlyViolation(
                    "ClickHouse table engine must be a bare local storage engine identifier".into(),
                ));
            }
            let engine = &eng_start[..eng_len];
            if !CLICKHOUSE_ALLOWED_ENGINES.contains(&engine.to_ascii_lowercase().as_str()) {
                return Err(QdxError::ReadOnlyViolation(format!(
                    "ClickHouse table engine '{engine}' is not permitted; only local storage engines are allowed"
                )));
            }
        }
    }
    Ok(())
}

/// Ensures every statement and object reference in `sql` stays within `allowed_database`
/// for profiles with `show_all_databases == false`.
pub fn ensure_sql_confined_to_database(
    sql: &str,
    dialect: SqlDialect,
    allowed_database: &str,
) -> Result<()> {
    let allowed = allowed_database.trim();
    if allowed.is_empty() {
        return Ok(());
    }
    check_sql_input_limits_in(sql, dialect)?;
    let statements = Parser::parse_sql(&*dialect.parser(), sql.trim())
        .map_err(|err| QdxError::Query(err.to_string()))?;

    let check_db_ident = |first: &str| -> Result<()> {
        let permitted = match dialect {
            SqlDialect::Mysql | SqlDialect::ClickHouse | SqlDialect::Postgres => first == allowed,
            SqlDialect::DuckDb => {
                first.eq_ignore_ascii_case(allowed)
                    || first.eq_ignore_ascii_case("main")
                    || first.eq_ignore_ascii_case("temp")
            }
            SqlDialect::Sqlite => {
                first.eq_ignore_ascii_case("main") || first.eq_ignore_ascii_case("temp")
            }
        };
        if !permitted {
            return Err(QdxError::ReadOnlyViolation(format!(
                "query references database '{first}' outside the profile's allowed database '{allowed}'"
            )));
        }
        Ok(())
    };

    let check_name = |name: &sqlparser::ast::ObjectName| -> Result<()> {
        let idents: Vec<String> = name
            .0
            .iter()
            .filter_map(|p| p.as_ident().map(|i| i.value.clone()))
            .collect();
        if idents.len() < 2 {
            return Ok(());
        }
        let first = idents[0].as_str();
        let permitted = match dialect {
            SqlDialect::Mysql | SqlDialect::ClickHouse => first == allowed,
            SqlDialect::Postgres => {
                if idents.len() >= 3 {
                    first == allowed
                } else {
                    true
                }
            }
            SqlDialect::DuckDb => {
                if idents.len() >= 3 {
                    first.eq_ignore_ascii_case(allowed)
                        || first.eq_ignore_ascii_case("main")
                        || first.eq_ignore_ascii_case("temp")
                } else {
                    true
                }
            }
            SqlDialect::Sqlite => {
                first.eq_ignore_ascii_case("main") || first.eq_ignore_ascii_case("temp")
            }
        };
        if !permitted {
            return Err(QdxError::ReadOnlyViolation(format!(
                "query references database '{first}' outside the profile's allowed database '{allowed}'"
            )));
        }
        Ok(())
    };

    fn walk_fn_args_names(
        args: &sqlparser::ast::FunctionArguments,
        depth: u32,
        allowed: &str,
        check_db_ident: &dyn Fn(&str) -> Result<()>,
        check_name: &dyn Fn(&sqlparser::ast::ObjectName) -> Result<()>,
    ) -> Result<()> {
        if let sqlparser::ast::FunctionArguments::List(list) = args {
            for arg in &list.args {
                if let sqlparser::ast::FunctionArg::Unnamed(
                    sqlparser::ast::FunctionArgExpr::Expr(e),
                )
                | sqlparser::ast::FunctionArg::Named {
                    arg: sqlparser::ast::FunctionArgExpr::Expr(e),
                    ..
                } = arg
                {
                    walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
        }
        Ok(())
    }

    fn walk_expr_names(
        expr: &Expr,
        depth: u32,
        allowed: &str,
        check_db_ident: &dyn Fn(&str) -> Result<()>,
        check_name: &dyn Fn(&sqlparser::ast::ObjectName) -> Result<()>,
    ) -> Result<()> {
        if depth > MAX_READONLY_WALK_DEPTH {
            return Err(QdxError::Query("SQL expression nesting exceeds limit".into()));
        }
        match expr {
            Expr::Subquery(q) | Expr::Exists { subquery: q, .. } => {
                walk_query_names(q, depth + 1, allowed, check_db_ident, check_name)?;
            }
            Expr::In { expr, target, .. } => {
                walk_expr_names(expr, depth + 1, allowed, check_db_ident, check_name)?;
                match target {
                    InTarget::List(exprs) => {
                        for item in exprs {
                            walk_expr_names(item, depth + 1, allowed, check_db_ident, check_name)?;
                        }
                    }
                    InTarget::Subquery(subquery) => {
                        walk_query_names(subquery, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                    InTarget::Unnest(inner) => {
                        walk_expr_names(inner, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                    InTarget::Table { name, args } => {
                        check_name(name)?;
                        if let Some(args) = args {
                            for arg in args {
                                if let sqlparser::ast::FunctionArg::Unnamed(
                                    sqlparser::ast::FunctionArgExpr::Expr(e),
                                )
                                | sqlparser::ast::FunctionArg::Named {
                                    arg: sqlparser::ast::FunctionArgExpr::Expr(e),
                                    ..
                                } = arg
                                {
                                    walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                                }
                            }
                        }
                    }
                }
            }
            Expr::Between {
                expr, low, high, ..
            } => {
                walk_expr_names(expr, depth + 1, allowed, check_db_ident, check_name)?;
                walk_expr_names(low, depth + 1, allowed, check_db_ident, check_name)?;
                walk_expr_names(high, depth + 1, allowed, check_db_ident, check_name)?;
            }
            Expr::BinaryOp { left, right, .. }
            | Expr::AnyOp { left, right, .. }
            | Expr::AllOp { left, right, .. }
            | Expr::IsDistinctFrom(left, right)
            | Expr::IsNotDistinctFrom(left, right)
            | Expr::Like {
                expr: left,
                pattern: right,
                ..
            }
            | Expr::ILike {
                expr: left,
                pattern: right,
                ..
            }
            | Expr::AtTimeZone {
                timestamp: left,
                time_zone: right,
            }
            | Expr::Position {
                expr: left,
                r#in: right,
            } => {
                walk_expr_names(left, depth + 1, allowed, check_db_ident, check_name)?;
                walk_expr_names(right, depth + 1, allowed, check_db_ident, check_name)?;
            }
            Expr::Identifier(_)
            | Expr::CompoundIdentifier(_)
            | Expr::Value(_)
            | Expr::TypedString(_)
            | Expr::Wildcard(_)
            | Expr::QualifiedWildcard(_, _)
            | Expr::MatchAgainst { .. } => {}
            Expr::RLike { expr, pattern, .. } | Expr::SimilarTo { expr, pattern, .. } => {
                walk_expr_names(expr, depth + 1, allowed, check_db_ident, check_name)?;
                walk_expr_names(pattern, depth + 1, allowed, check_db_ident, check_name)?;
            }
            Expr::Convert { expr, styles, .. } => {
                walk_expr_names(expr, depth + 1, allowed, check_db_ident, check_name)?;
                for style in styles {
                    walk_expr_names(style, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            Expr::Overlay {
                expr,
                overlay_what,
                overlay_from,
                overlay_for,
            } => {
                walk_expr_names(expr, depth + 1, allowed, check_db_ident, check_name)?;
                walk_expr_names(overlay_what, depth + 1, allowed, check_db_ident, check_name)?;
                walk_expr_names(overlay_from, depth + 1, allowed, check_db_ident, check_name)?;
                if let Some(overlay_for) = overlay_for {
                    walk_expr_names(overlay_for, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            Expr::Struct { values, .. } => {
                for v in values {
                    walk_expr_names(v, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            Expr::Dictionary(fields) => {
                for f in fields {
                    walk_expr_names(&f.value, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            Expr::Map(map) => {
                for entry in &map.entries {
                    walk_expr_names(&entry.key, depth + 1, allowed, check_db_ident, check_name)?;
                    walk_expr_names(&entry.value, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            Expr::Lambda(lambda) => walk_expr_names(&lambda.body, depth + 1, allowed, check_db_ident, check_name)?,
            Expr::Interval(interval) => walk_expr_names(&interval.value, depth + 1, allowed, check_db_ident, check_name)?,
            Expr::GroupingSets(groups) | Expr::Cube(groups) | Expr::Rollup(groups) => {
                for group in groups {
                    for e in group {
                        walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                }
            }
            Expr::MemberOf(member_of) => {
                walk_expr_names(&member_of.value, depth + 1, allowed, check_db_ident, check_name)?;
                walk_expr_names(&member_of.array, depth + 1, allowed, check_db_ident, check_name)?;
            }
            Expr::JsonAccess { value, path } => {
                walk_expr_names(value, depth + 1, allowed, check_db_ident, check_name)?;
                for elem in &path.path {
                    match elem {
                        JsonPathElem::Dot { .. } => {}
                        JsonPathElem::Bracket { key } | JsonPathElem::ColonBracket { key } => {
                            walk_expr_names(key, depth + 1, allowed, check_db_ident, check_name)?;
                        }
                    }
                }
            }
            Expr::CompoundFieldAccess {
                root,
                access_chain,
            } => {
                walk_expr_names(root, depth + 1, allowed, check_db_ident, check_name)?;
                for access in access_chain {
                    match access {
                        AccessExpr::Dot(e) => walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?,
                        AccessExpr::Subscript(Subscript::Index { index }) => {
                            walk_expr_names(index, depth + 1, allowed, check_db_ident, check_name)?;
                        }
                        AccessExpr::Subscript(Subscript::Slice {
                            lower_bound,
                            upper_bound,
                            stride,
                        }) => {
                            for e in [lower_bound, upper_bound, stride].into_iter().flatten() {
                                walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                            }
                        }
                    }
                }
            }
            Expr::UnaryOp { expr, .. }
            | Expr::Nested(expr)
            | Expr::IsNull(expr)
            | Expr::IsNotNull(expr)
            | Expr::IsTrue(expr)
            | Expr::IsFalse(expr)
            | Expr::IsNotTrue(expr)
            | Expr::IsNotFalse(expr)
            | Expr::IsUnknown(expr)
            | Expr::IsNotUnknown(expr)
            | Expr::IsJson { expr, .. }
            | Expr::IsNormalized { expr, .. }
            | Expr::OuterJoin(expr)
            | Expr::Prior(expr)
            | Expr::Cast { expr, .. }
            | Expr::Extract { expr, .. }
            | Expr::Ceil { expr, .. }
            | Expr::Floor { expr, .. }
            | Expr::Collate { expr, .. }
            | Expr::Prefixed { value: expr, .. }
            | Expr::Named { expr, .. } => {
                walk_expr_names(expr, depth + 1, allowed, check_db_ident, check_name)?;
            }
            Expr::Trim {
                expr,
                trim_what,
                trim_characters,
                ..
            } => {
                walk_expr_names(expr, depth + 1, allowed, check_db_ident, check_name)?;
                if let Some(what) = trim_what {
                    walk_expr_names(what, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(chars) = trim_characters {
                    for c in chars {
                        walk_expr_names(c, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                }
            }
            Expr::Substring {
                expr,
                substring_from,
                substring_for,
                ..
            } => {
                walk_expr_names(expr, depth + 1, allowed, check_db_ident, check_name)?;
                if let Some(from) = substring_from {
                    walk_expr_names(from, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(for_len) = substring_for {
                    walk_expr_names(for_len, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            Expr::Tuple(exprs) => {
                for e in exprs {
                    walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            Expr::Array(arr) => {
                for e in &arr.elem {
                    walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            Expr::Function(f) => {
                walk_fn_args_names(&f.args, depth, allowed, check_db_ident, check_name)?;
                if let Some(filter) = &f.filter {
                    walk_expr_names(filter, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(sqlparser::ast::WindowType::WindowSpec(spec)) = &f.over {
                    for e in &spec.partition_by {
                        walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                    for o in &spec.order_by {
                        walk_expr_names(&o.expr, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                }
            }
            Expr::Case {
                operand,
                conditions,
                else_result,
                ..
            } => {
                if let Some(op) = operand {
                    walk_expr_names(op, depth + 1, allowed, check_db_ident, check_name)?;
                }
                for cw in conditions {
                    walk_expr_names(&cw.condition, depth + 1, allowed, check_db_ident, check_name)?;
                    walk_expr_names(&cw.result, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(e) = else_result {
                    walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn walk_join_operator_names(
        op: &JoinOperator,
        depth: u32,
        allowed: &str,
        check_db_ident: &dyn Fn(&str) -> Result<()>,
        check_name: &dyn Fn(&sqlparser::ast::ObjectName) -> Result<()>,
    ) -> Result<()> {
        let constraint = match op {
            JoinOperator::Join(c)
            | JoinOperator::Inner(c)
            | JoinOperator::Left(c)
            | JoinOperator::LeftOuter(c)
            | JoinOperator::Right(c)
            | JoinOperator::RightOuter(c)
            | JoinOperator::FullOuter(c)
            | JoinOperator::CrossJoin(c)
            | JoinOperator::Semi(c)
            | JoinOperator::LeftSemi(c)
            | JoinOperator::RightSemi(c)
            | JoinOperator::Anti(c)
            | JoinOperator::LeftAnti(c)
            | JoinOperator::RightAnti(c)
            | JoinOperator::StraightJoin(c) => c,
            JoinOperator::AsOf {
                match_condition,
                constraint,
            } => {
                walk_expr_names(match_condition, depth + 1, allowed, check_db_ident, check_name)?;
                constraint
            }
            _ => return Ok(()),
        };
        if let JoinConstraint::On(expr) = constraint {
            walk_expr_names(expr, depth + 1, allowed, check_db_ident, check_name)?;
        }
        Ok(())
    }

    fn walk_table_with_joins_names(
        twj: &TableWithJoins,
        depth: u32,
        allowed: &str,
        check_db_ident: &dyn Fn(&str) -> Result<()>,
        check_name: &dyn Fn(&sqlparser::ast::ObjectName) -> Result<()>,
    ) -> Result<()> {
        walk_table_factor_names(&twj.relation, depth + 1, allowed, check_db_ident, check_name)?;
        for j in &twj.joins {
            walk_table_factor_names(&j.relation, depth + 1, allowed, check_db_ident, check_name)?;
            walk_join_operator_names(&j.join_operator, depth + 1, allowed, check_db_ident, check_name)?;
        }
        Ok(())
    }

    fn walk_table_factor_names(
        tf: &TableFactor,
        depth: u32,
        allowed: &str,
        check_db_ident: &dyn Fn(&str) -> Result<()>,
        check_name: &dyn Fn(&sqlparser::ast::ObjectName) -> Result<()>,
    ) -> Result<()> {
        if depth > MAX_READONLY_WALK_DEPTH {
            return Err(QdxError::Query("SQL query nesting exceeds limit".into()));
        }
        match tf {
            TableFactor::Table { name, args, .. } => {
                check_name(name)?;
                if let Some(tf_args) = args {
                    for arg in &tf_args.args {
                        if let sqlparser::ast::FunctionArg::Unnamed(
                            sqlparser::ast::FunctionArgExpr::Expr(e),
                        )
                        | sqlparser::ast::FunctionArg::Named {
                            arg: sqlparser::ast::FunctionArgExpr::Expr(e),
                            ..
                        } = arg
                        {
                            walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                        }
                    }
                }
            }
            TableFactor::Derived { subquery, .. } => {
                walk_query_names(subquery, depth + 1, allowed, check_db_ident, check_name)?;
            }
            TableFactor::NestedJoin {
                table_with_joins, ..
            } => {
                walk_table_with_joins_names(table_with_joins, depth + 1, allowed, check_db_ident, check_name)?;
            }
            TableFactor::UNNEST { array_exprs, .. } => {
                for e in array_exprs {
                    walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            TableFactor::Pivot { table, .. } | TableFactor::Unpivot { table, .. } => {
                walk_table_factor_names(table, depth + 1, allowed, check_db_ident, check_name)?;
            }
            _ => {
                return Err(QdxError::ReadOnlyViolation(
                    "table factor is not permitted on a database-confined profile".into(),
                ));
            }
        }
        Ok(())
    }

    fn walk_set_expr_names(
        body: &SetExpr,
        depth: u32,
        allowed: &str,
        check_db_ident: &dyn Fn(&str) -> Result<()>,
        check_name: &dyn Fn(&sqlparser::ast::ObjectName) -> Result<()>,
    ) -> Result<()> {
        if depth > MAX_READONLY_WALK_DEPTH {
            return Err(QdxError::Query("SQL query nesting exceeds limit".into()));
        }
        match body {
            SetExpr::Select(select) => {
                for item in &select.projection {
                    match item {
                        SelectItem::UnnamedExpr(e)
                        | SelectItem::ExprWithAlias { expr: e, .. } => {
                            walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                        }
                        _ => {}
                    }
                }
                for twj in &select.from {
                    walk_table_with_joins_names(twj, depth + 1, allowed, check_db_ident, check_name)?;
                }
                for lv in &select.lateral_views {
                    walk_expr_names(&lv.lateral_view, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(prewhere) = &select.prewhere {
                    walk_expr_names(prewhere, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(sel) = &select.selection {
                    walk_expr_names(sel, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let GroupByExpr::Expressions(exprs, _) = &select.group_by {
                    for e in exprs {
                        walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                }
                if let Some(having) = &select.having {
                    walk_expr_names(having, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(Distinct::On(exprs)) = &select.distinct {
                    for e in exprs {
                        walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                }
                if let Some(TopQuantity::Expr(expr)) =
                    select.top.as_ref().and_then(|top| top.quantity.as_ref())
                {
                    walk_expr_names(expr, depth + 1, allowed, check_db_ident, check_name)?;
                }
                for cb in &select.connect_by {
                    match cb {
                        ConnectByKind::ConnectBy { relationships, .. } => {
                            for e in relationships {
                                walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                            }
                        }
                        ConnectByKind::StartWith { condition, .. } => {
                            walk_expr_names(
                                condition,
                                depth + 1,
                                allowed,
                                check_db_ident,
                                check_name,
                            )?;
                        }
                    }
                }
                for e in &select.cluster_by {
                    walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                }
                for e in &select.distribute_by {
                    walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                }
                for o in &select.sort_by {
                    walk_expr_names(&o.expr, depth + 1, allowed, check_db_ident, check_name)?;
                }
                for def in &select.named_window {
                    if let NamedWindowExpr::WindowSpec(spec) = &def.1 {
                        for e in &spec.partition_by {
                            walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                        }
                        for o in &spec.order_by {
                            walk_expr_names(
                                &o.expr,
                                depth + 1,
                                allowed,
                                check_db_ident,
                                check_name,
                            )?;
                        }
                    }
                }
                if let Some(qualify) = &select.qualify {
                    walk_expr_names(qualify, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            SetExpr::Query(q) => {
                walk_query_names(q, depth + 1, allowed, check_db_ident, check_name)?
            }
            SetExpr::SetOperation { left, right, .. } => {
                walk_set_expr_names(left, depth + 1, allowed, check_db_ident, check_name)?;
                walk_set_expr_names(right, depth + 1, allowed, check_db_ident, check_name)?;
            }
            SetExpr::Values(values) => {
                for row in &values.rows {
                    for e in &row.content {
                        walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                }
            }
            SetExpr::Table(t) => {
                if let Some(schema) = &t.schema_name {
                    let parts = vec![
                        sqlparser::ast::ObjectNamePart::Identifier(schema.clone()),
                        sqlparser::ast::ObjectNamePart::Identifier(
                            t.table_name
                                .clone()
                                .unwrap_or_else(|| sqlparser::ast::Ident::new("_")),
                        ),
                    ];
                    check_name(&sqlparser::ast::ObjectName(parts))?;
                }
            }
            SetExpr::Insert(s) | SetExpr::Update(s) | SetExpr::Delete(s) | SetExpr::Merge(s) => {
                walk_stmt(s, depth + 1, allowed, check_db_ident, check_name)?;
            }
        }
        Ok(())
    }

    fn walk_query_names(
        q: &Query,
        depth: u32,
        allowed: &str,
        check_db_ident: &dyn Fn(&str) -> Result<()>,
        check_name: &dyn Fn(&sqlparser::ast::ObjectName) -> Result<()>,
    ) -> Result<()> {
        if depth > MAX_READONLY_WALK_DEPTH {
            return Err(QdxError::Query("SQL query nesting exceeds limit".into()));
        }
        if !q.pipe_operators.is_empty() {
            return Err(QdxError::ReadOnlyViolation(
                "pipe operators are not permitted on a database-confined profile".into(),
            ));
        }
        if let Some(with) = &q.with {
            for cte in &with.cte_tables {
                walk_query_names(&cte.query, depth + 1, allowed, check_db_ident, check_name)?;
            }
        }
        walk_set_expr_names(&q.body, depth + 1, allowed, check_db_ident, check_name)?;
        if let Some(order_by) = &q.order_by
            && let OrderByKind::Expressions(exprs) = &order_by.kind
        {
            for o in exprs {
                walk_expr_names(&o.expr, depth + 1, allowed, check_db_ident, check_name)?;
            }
        }
        if let Some(fetch) = &q.fetch
            && let Some(qty) = &fetch.quantity
        {
            walk_expr_names(qty, depth + 1, allowed, check_db_ident, check_name)?;
        }
        if let Some(limit_clause) = &q.limit_clause {
            match limit_clause {
                LimitClause::LimitOffset { limit, offset, .. } => {
                    if let Some(l) = limit {
                        walk_expr_names(l, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                    if let Some(o) = offset {
                        walk_expr_names(&o.value, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                }
                LimitClause::OffsetCommaLimit { offset, limit } => {
                    walk_expr_names(offset, depth + 1, allowed, check_db_ident, check_name)?;
                    walk_expr_names(limit, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
        }
        Ok(())
    }

    fn walk_show_options(
        show_options: &sqlparser::ast::ShowStatementOptions,
        allowed: &str,
        check_db_ident: &dyn Fn(&str) -> Result<()>,
        check_name: &dyn Fn(&sqlparser::ast::ObjectName) -> Result<()>,
        check_parent_as_db: bool,
    ) -> Result<()> {
        if let Some(show_in) = &show_options.show_in
            && let Some(parent_name) = &show_in.parent_name
        {
            check_name(parent_name)?;
            let parent_is_db = check_parent_as_db
                || matches!(
                    show_in.parent_type,
                    Some(
                        sqlparser::ast::ShowStatementInParentType::Database
                            | sqlparser::ast::ShowStatementInParentType::Schema
                    )
                );
            if parent_is_db
                && let Some(first) = parent_name.0.first().and_then(|p| p.as_ident())
            {
                check_db_ident(&first.value)?;
            }
        }
        if let Some(pos) = &show_options.filter_position {
            let filter = match pos {
                ShowStatementFilterPosition::Infix(f)
                | ShowStatementFilterPosition::Suffix(f) => f,
            };
            if let ShowStatementFilter::Where(expr) = filter {
                walk_expr_names(expr, 0, allowed, check_db_ident, check_name)?;
            }
        }
        if let Some(limit) = &show_options.limit {
            walk_expr_names(limit, 0, allowed, check_db_ident, check_name)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_stmt(
        stmt: &Statement,
        depth: u32,
        allowed: &str,
        check_db_ident: &dyn Fn(&str) -> Result<()>,
        check_name: &dyn Fn(&sqlparser::ast::ObjectName) -> Result<()>,
    ) -> Result<()> {
        if depth > MAX_READONLY_WALK_DEPTH {
            return Err(QdxError::Query("SQL statement nesting exceeds limit".into()));
        }
        match stmt {
            Statement::Use(_) => {
                return Err(QdxError::ReadOnlyViolation(format!(
                    "USE statement is not permitted on a profile confined to database '{allowed}'"
                )));
            }
            Statement::Query(q) => walk_query_names(q, depth + 1, allowed, check_db_ident, check_name)?,
            Statement::Explain { statement, .. } => {
                walk_stmt(statement.as_ref(), depth + 1, allowed, check_db_ident, check_name)?;
            }
            Statement::Insert(ins) => {
                if let sqlparser::ast::TableObject::TableName(name) = &ins.table {
                    check_name(name)?;
                }
                if let Some(src) = &ins.source {
                    walk_query_names(src, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            Statement::Update(upd) => {
                walk_table_with_joins_names(&upd.table, depth + 1, allowed, check_db_ident, check_name)?;
                for a in &upd.assignments {
                    walk_expr_names(&a.value, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(from) = &upd.from {
                    let tables = match from {
                        sqlparser::ast::UpdateTableFromKind::BeforeSet(t)
                        | sqlparser::ast::UpdateTableFromKind::AfterSet(t) => t,
                    };
                    for twj in tables {
                        walk_table_with_joins_names(twj, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                }
                if let Some(sel) = &upd.selection {
                    walk_expr_names(sel, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(returning) = &upd.returning {
                    for item in returning {
                        if let SelectItem::UnnamedExpr(e)
                        | SelectItem::ExprWithAlias { expr: e, .. } = item
                        {
                            walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                        }
                    }
                }
            }
            Statement::Delete(del) => {
                for t in &del.tables {
                    check_name(t)?;
                }
                let from = match &del.from {
                    sqlparser::ast::FromTable::WithFromKeyword(f)
                    | sqlparser::ast::FromTable::WithoutKeyword(f) => f,
                };
                for twj in from {
                    walk_table_with_joins_names(twj, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(using) = &del.using {
                    for twj in using {
                        walk_table_with_joins_names(twj, depth + 1, allowed, check_db_ident, check_name)?;
                    }
                }
                if let Some(sel) = &del.selection {
                    walk_expr_names(sel, depth + 1, allowed, check_db_ident, check_name)?;
                }
                if let Some(returning) = &del.returning {
                    for item in returning {
                        if let SelectItem::UnnamedExpr(e)
                        | SelectItem::ExprWithAlias { expr: e, .. } = item
                        {
                            walk_expr_names(e, depth + 1, allowed, check_db_ident, check_name)?;
                        }
                    }
                }
            }
            Statement::CreateTable(ct) => {
                check_name(&ct.name)?;
                if let Some(q) = &ct.query {
                    walk_query_names(q, depth + 1, allowed, check_db_ident, check_name)?;
                }
            }
            Statement::Drop { names, .. } => {
                for name in names {
                    check_name(name)?;
                }
            }
            Statement::Truncate(tr) => {
                for target in &tr.table_names {
                    check_name(&target.name)?;
                }
            }
            Statement::AlterTable(at) => {
                check_name(&at.name)?;
                for op in &at.operations {
                    if let sqlparser::ast::AlterTableOperation::RenameTable { table_name } = op {
                        match table_name {
                            sqlparser::ast::RenameTableNameKind::To(name)
                            | sqlparser::ast::RenameTableNameKind::As(name) => {
                                check_name(name)?;
                            }
                        }
                    }
                }
            }
            Statement::CreateIndex(ci) => {
                if let Some(name) = &ci.name {
                    check_name(name)?;
                }
                check_name(&ci.table_name)?;
            }
            Statement::CreateView(cv) => {
                check_name(&cv.name)?;
                walk_query_names(&cv.query, depth + 1, allowed, check_db_ident, check_name)?;
            }
            Statement::ShowTables { show_options, .. } => {
                walk_show_options(show_options, allowed, check_db_ident, check_name, true)?;
            }
            Statement::ShowColumns { show_options, .. } => {
                walk_show_options(show_options, allowed, check_db_ident, check_name, false)?;
            }
            Statement::ShowCreate { obj_name, .. } => {
                check_name(obj_name)?;
            }
            Statement::ExplainTable { table_name, .. } => {
                check_name(table_name)?;
            }
            other => {
                return Err(QdxError::ReadOnlyViolation(format!(
                    "statement '{}' is not permitted on a profile confined to database '{allowed}'",
                    other
                )));
            }
        }
        Ok(())
    }

    for stmt in &statements {
        walk_stmt(stmt, 0, allowed, &check_db_ident, &check_name)?;
    }
    Ok(())
}

fn rendered_statement_error(detail: impl std::fmt::Display) -> QdxError {
    QdxError::ReadOnlyViolation(format!(
        "rendered SQL cannot be re-verified as the validated statement: {detail}"
    ))
}

/// Fails closed unless `rendered` (the `Display` form of `stmt`) parses back with the grammar
/// of `dialect` into exactly one statement that re-validates under the readonly rules (when
/// `readonly`) and is the very same AST. The policy checks ran on the parsed tree, so they
/// cover the executed text only if the rendering cannot change its meaning: a form that
/// re-parses differently, into a batch, or not at all is refused under every policy, and so are
/// a rendering whose string literals the two backslash readings lex differently and one whose
/// dollar-quote tags admit two readings.
fn ensure_rendered_statement_matches_in(
    stmt: &Statement,
    rendered: &str,
    readonly: bool,
    dialect: SqlDialect,
) -> Result<()> {
    let lexicon = dialect.lexicon();
    ensure_no_backslash_quote_differential_in(rendered, lexicon)?;
    ensure_no_dollar_quote_tag_differential_in(rendered, lexicon)?;
    let mut reparsed = Parser::parse_sql(&*dialect.parser(), rendered)
        .map_err(|err| rendered_statement_error(format!("re-parsing failed: {err}")))?;
    if reparsed.len() != 1 {
        return Err(rendered_statement_error(format!(
            "re-parses into {} statements, expected exactly 1",
            reparsed.len()
        )));
    }
    let Some(reparsed) = reparsed.pop() else {
        return Err(rendered_statement_error("re-parses into no statements"));
    };
    if readonly {
        ensure_sql_statement_readonly_in(&reparsed, dialect)?;
    }
    if reparsed != *stmt {
        return Err(rendered_statement_error(
            "re-parses into a different statement",
        ));
    }
    Ok(())
}

/// The PostgreSQL-only form, kept for the tests that exercise these directly.
#[cfg(test)]
/// [`ensure_rendered_statement_matches_in`] with the grammar and rules of PostgreSQL.
fn ensure_rendered_statement_matches(
    stmt: &Statement,
    rendered: &str,
    readonly: bool,
) -> Result<()> {
    ensure_rendered_statement_matches_in(stmt, rendered, readonly, SqlDialect::Postgres)
}

/// Depth bound for a statement under a read-write policy: the statement's own query, or the
/// query an `EXPLAIN` wraps.
fn ensure_statement_depth_bounded(stmt: &Statement, dialect: SqlDialect) -> Result<()> {
    match stmt {
        Statement::Query(query) => ensure_query_depth_bounded_in(query, dialect),
        Statement::Explain { statement, .. } => ensure_statement_depth_bounded(statement, dialect),
        _ => Ok(()),
    }
}

fn ensure_sql_statement_readonly_in(stmt: &Statement, dialect: SqlDialect) -> Result<()> {
    match stmt {
        Statement::Query(query) => {
            ensure_query_readonly_in(query, dialect)?;
            ensure_query_functions_safe_in(query, dialect)
        }
        Statement::Explain { statement, .. } => {
            ensure_sql_statement_readonly_in(statement, dialect)?;
            Ok(())
        }
        // `EXPLAIN` and a query are all every dialect has in common; what else only reads
        // (`SHOW` for PostgreSQL) is the dialect's own business. The expressions such a
        // statement carries are judged by the function rules all the same.
        other if dialect.reads_outside_a_query(other) => {
            ensure_show_expressions_safe(other, dialect)
        }
        other => Err(QdxError::ReadOnlyViolation(format!(
            "statement '{}' is not permitted in readonly mode",
            statement_label_in(other, dialect)
        ))),
    }
}

fn statement_label(stmt: &Statement) -> &'static str {
    match stmt {
        Statement::Insert(_) => "INSERT",
        Statement::Update { .. } => "UPDATE",
        Statement::Delete(_) => "DELETE",
        Statement::Merge { .. } => "MERGE",
        Statement::CreateTable(_)
        | Statement::CreateView { .. }
        | Statement::CreateIndex(_)
        | Statement::CreateSchema { .. } => "CREATE",
        Statement::AlterTable { .. } | Statement::AlterIndex { .. } => "ALTER",
        Statement::Drop { .. } => "DROP",
        Statement::Truncate { .. } => "TRUNCATE",
        Statement::Grant { .. } | Statement::Revoke { .. } => "PERMISSION",
        Statement::Copy { .. } => "COPY",
        Statement::Call(_) => "CALL",
        Statement::ShowVariable { .. } | Statement::ShowProcessList { .. } => "SHOW",
        _ => "WRITE/ADMIN",
    }
}

/// [`statement_label`] with the statements only `dialect` has: for SQLite the ones that
/// manage a transaction or change the settings of the connection, for ClickHouse the
/// statements that cancel work, rewrite or re-label tables, or change the session.
fn statement_label_in(stmt: &Statement, dialect: SqlDialect) -> &'static str {
    match dialect {
        SqlDialect::Sqlite => match stmt {
            Statement::Pragma { .. } => "PRAGMA",
            Statement::AttachDatabase { .. } => "ATTACH",
            Statement::StartTransaction { .. } => "BEGIN",
            Statement::Commit { .. } => "COMMIT",
            Statement::Rollback { .. } => "ROLLBACK",
            Statement::Savepoint { .. } => "SAVEPOINT",
            Statement::ReleaseSavepoint { .. } => "RELEASE",
            Statement::Vacuum(_) => "VACUUM",
            Statement::Analyze(_) => "ANALYZE",
            _ => statement_label(stmt),
        },
        SqlDialect::ClickHouse => match stmt {
            Statement::Kill { .. } => "KILL",
            Statement::OptimizeTable { .. } => "OPTIMIZE",
            Statement::Set(_) => "SET",
            Statement::Use(_) => "USE",
            Statement::RenameTable(_) => "RENAME",
            Statement::AttachDatabase { .. } => "ATTACH",
            _ => statement_label(stmt),
        },
        // The statements of the DuckDB grammar that manage a transaction, bring an extension
        // in, attach a database, or change the settings of the connection.
        SqlDialect::DuckDb => match stmt {
            Statement::Pragma { .. } => "PRAGMA",
            Statement::AttachDuckDBDatabase { .. } => "ATTACH",
            Statement::DetachDuckDBDatabase { .. } => "DETACH",
            Statement::Load { .. } => "LOAD",
            Statement::Install { .. } => "INSTALL",
            Statement::Set(_) => "SET",
            Statement::Reset(_) => "RESET",
            Statement::Use(_) => "USE",
            Statement::StartTransaction { .. } => "BEGIN",
            Statement::Commit { .. } => "COMMIT",
            Statement::Rollback { .. } => "ROLLBACK",
            Statement::Savepoint { .. } => "SAVEPOINT",
            Statement::ReleaseSavepoint { .. } => "RELEASE",
            Statement::Vacuum(_) => "VACUUM",
            Statement::Analyze(_) => "ANALYZE",
            Statement::CreateSecret { .. } => "CREATE SECRET",
            Statement::DropSecret { .. } => "DROP SECRET",
            _ => statement_label(stmt),
        },
        // The statements of the MySQL grammar that change the session, hold locks, load a
        // file, run text prepared earlier, or stop another session.
        SqlDialect::Mysql => match stmt {
            Statement::Set(_) => "SET",
            Statement::Use(_) => "USE",
            Statement::Kill { .. } => "KILL",
            Statement::Flush { .. } => "FLUSH",
            Statement::Reset { .. } => "RESET",
            Statement::LockTables { .. } => "LOCK TABLES",
            Statement::UnlockTables => "UNLOCK TABLES",
            Statement::Prepare { .. } => "PREPARE",
            Statement::Execute { .. } => "EXECUTE",
            Statement::Deallocate { .. } => "DEALLOCATE",
            _ => statement_label(stmt),
        },
        SqlDialect::Postgres => statement_label(stmt),
    }
}

/// Judges, by the readonly function rules, every expression a `SHOW` statement carries: the
/// `WHERE` filter of its options, and the `WHERE` filter of `SHOW VARIABLES`.
/// The server evaluates these as it would in a query, so a call hidden in one
/// (`SHOW COLUMNS FROM t WHERE Field = sleep(10)`) is refused like a call in a `SELECT`.
/// A statement without such expressions, or under a dialect whose `SHOW` has none, passes.
fn ensure_show_expressions_safe(stmt: &Statement, dialect: SqlDialect) -> Result<()> {
    let filter_position = match stmt {
        Statement::ShowTables { show_options, .. }
        | Statement::ShowColumns { show_options, .. } => show_options.filter_position.as_ref(),
        _ => None,
    };
    let exprs: Vec<&Expr> = filter_position
        .into_iter()
        .map(|position| match position {
            ShowStatementFilterPosition::Infix(filter)
            | ShowStatementFilterPosition::Suffix(filter) => filter,
        })
        .chain(match stmt {
            Statement::ShowVariables { filter, .. } => filter.as_ref(),
            _ => None,
        })
        .filter_map(|filter| match filter {
            ShowStatementFilter::Where(expr) => Some(expr),
            _ => None,
        })
        .collect();
    if exprs.is_empty() {
        return Ok(());
    }
    let _previous = WalkRulesGuard::enter(WalkRuleSet::ReadOnly, dialect);
    exprs
        .into_iter()
        .try_for_each(|expr| walk_expr_functions(expr, 0))
}

/// Enforces the readonly rules on the structure of `query` at every nesting depth: no
/// row-locking clause, no `SELECT ... INTO`, and no data-modifying statement, whether in the
/// top-level query, in a CTE, in a set operation, or in any subquery, derived table, or other
/// nested `Query`. Functions are not judged here: [`ensure_query_functions_safe_in`] runs the
/// same walk with the function allow-list added, so every caller runs both.
fn ensure_query_readonly_in(query: &Query, dialect: SqlDialect) -> Result<()> {
    let _previous = WalkRulesGuard::enter(WalkRuleSet::ReadOnlyStructure, dialect);
    walk_query_functions(query, 0)
}

/// The PostgreSQL-only form, kept for the tests that exercise these directly.
#[cfg(test)]
/// [`ensure_query_readonly_in`] with the rules of PostgreSQL.
fn ensure_query_readonly(query: &Query) -> Result<()> {
    ensure_query_readonly_in(query, SqlDialect::Postgres)
}

/// Rejects every row-locking clause (`FOR UPDATE`, `FOR SHARE`, `FOR NO KEY UPDATE`,
/// `FOR KEY SHARE`, ...): a readonly statement must not hold row locks, and PostgreSQL grants
/// them inside a READ ONLY transaction, so the database-side backstop does not apply.
fn ensure_no_locks(query: &Query) -> Result<()> {
    if !query.locks.is_empty() {
        return Err(QdxError::ReadOnlyViolation(
            "row-locking clauses (FOR UPDATE / FOR SHARE / FOR NO KEY UPDATE / FOR KEY SHARE) are not permitted in readonly mode".into(),
        ));
    }
    Ok(())
}

/// Refuses the `SETTINGS` clause of a readonly ClickHouse query. Settings are what a call is
/// bounded with (`readonly`, `max_execution_time`, `max_result_rows`,
/// `result_overflow_mode`), and a clause inside the query can change them for that query, so
/// a readonly statement carries none at all rather than qdx judging each one harmless.
fn ensure_no_settings_clause(query: &Query) -> Result<()> {
    if walk_dialect() == SqlDialect::ClickHouse && query.settings.is_some() {
        return Err(QdxError::ReadOnlyViolation(
            "SETTINGS clauses are not permitted in readonly mode: they could change the \
             limits the query runs under"
                .into(),
        ));
    }
    Ok(())
}

/// Refuses the optimizer hints of a readonly MySQL query (`/*+ MAX_EXECUTION_TIME(0) */`,
/// `/*+ SET_VAR(max_execution_time = 0) */`). A hint sets how the statement runs, among
/// others the limits qdx bounds a call with, so a readonly statement carries none at all,
/// as it carries no `SETTINGS` clause for ClickHouse.
fn ensure_no_optimizer_hints(select: &Select) -> Result<()> {
    if walk_dialect() == SqlDialect::Mysql
        && walk_enforces_structure_rules()
        && !select.optimizer_hints.is_empty()
    {
        return Err(QdxError::ReadOnlyViolation(
            "optimizer hints (/*+ ... */) are not permitted in readonly mode: they could \
             change the limits the query runs under"
                .into(),
        ));
    }
    Ok(())
}

/// Refuses, under every policy, a ClickHouse `SELECT` that would not stay a plain read of
/// its own result: `SELECT ... INTO OUTFILE` writes the rows to a file on the server.
fn ensure_clickhouse_select_plain(select: &Select) -> Result<()> {
    if walk_dialect() == SqlDialect::ClickHouse && select.into.is_some() {
        return Err(QdxError::Query(
            "SELECT ... INTO writes the result to a file on the server and is never permitted"
                .into(),
        ));
    }
    Ok(())
}

/// Refuses, under every policy, a ClickHouse query carrying a `FORMAT` clause: the form the
/// rows come back in is qdx's to fix, because qdx decodes them.
fn ensure_clickhouse_query_plain(query: &Query) -> Result<()> {
    if walk_dialect() == SqlDialect::ClickHouse && query.format_clause.is_some() {
        return Err(QdxError::Query(
            "a FORMAT clause changes the form of the result and is not permitted: qdx chooses \
             the format it decodes"
                .into(),
        ));
    }
    Ok(())
}

/// Refuses, under every policy, a ClickHouse table "name" that is a URL or a file path
/// (`` `https://host/data` ``, `/data/events.csv`): ClickHouse reads the file at that path
/// or address as a table, the same thing the `file` and `url` functions do by name.
fn ensure_table_name_is_not_a_source(name: &ObjectName) -> Result<()> {
    if walk_dialect() != SqlDialect::ClickHouse {
        return Ok(());
    }
    let is_source = |ident: &Ident| {
        let value = &ident.value;
        value.contains("://")
            || value.starts_with('/')
            || value.starts_with("./")
            || value.starts_with("../")
            || value.starts_with("~/")
    };
    let names_a_source = name.0.iter().any(|part| match part {
        ObjectNamePart::Identifier(ident) => is_source(ident),
        ObjectNamePart::Function(_) => false,
    });
    if names_a_source {
        return Err(QdxError::Query(format!(
            "table '{name}' names a URL or file path: ClickHouse would read it from outside \
             the database, which is never permitted"
        )));
    }
    Ok(())
}

/// Refuses, under every policy, a table "name" written as a string literal
/// (`FROM '/data/events.csv'`, `JOIN 's3://bucket/x.parquet'`): the grammar of DuckDB reads a
/// string where a table goes, and DuckDB then reads the file at that path or address as a
/// table, the same thing the `read_csv` and `read_parquet` functions do by name. Under a
/// readonly policy a table is a table; under a write policy a file is still not reached
/// through a name.
fn ensure_table_name_is_not_a_file(name: &ObjectName) -> Result<()> {
    if walk_dialect() != SqlDialect::DuckDb {
        return Ok(());
    }
    let names_a_file = name.0.iter().any(|part| match part {
        ObjectNamePart::Identifier(ident) => ident.quote_style == Some('\''),
        ObjectNamePart::Function(_) => false,
    });
    if names_a_file {
        return Err(QdxError::Query(format!(
            "table '{name}' is written as a string literal: DuckDB would read it as a file \
             from outside the database, which is never permitted through a table name"
        )));
    }
    Ok(())
}

/// Whether `name` (compared ASCII-case-insensitively) is one of
/// [`CLICKHOUSE_FORBIDDEN_FUNCTIONS`].
fn is_forbidden_clickhouse_function(name: &str) -> bool {
    CLICKHOUSE_FORBIDDEN_FUNCTIONS
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
}

fn forbidden_function_error(name: &str) -> QdxError {
    QdxError::Query(format!(
        "function '{name}' reads or writes outside the database or runs code on the server, \
         which is never permitted"
    ))
}

/// Fails closed on a call to a function of [`CLICKHOUSE_FORBIDDEN_FUNCTIONS`], whichever
/// policy the walk runs under: as a scalar function, as a table function, or as a part of
/// a name. `leaf` is the final name segment, quoted or bare.
fn ensure_leaf_not_forbidden(leaf: &Ident) -> Result<()> {
    if walk_dialect() == SqlDialect::ClickHouse && is_forbidden_clickhouse_function(&leaf.value) {
        return Err(forbidden_function_error(&leaf.value));
    }
    Ok(())
}

/// [`ensure_leaf_not_forbidden`] for the called function `name`.
fn ensure_function_not_forbidden(name: &ObjectName) -> Result<()> {
    function_leaf_ident(name).map_or(Ok(()), ensure_leaf_not_forbidden)
}

/// Names called as functions in a rendered ClickHouse statement: every identifier outside
/// string literals and comments, bare or quoted with `"` or `` ` ``, that is followed by `(`.
fn called_function_names(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let is_name_byte = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$';
    let mut names = Vec::new();
    // The identifier just read, if any: whitespace keeps it pending, anything else clears it.
    let mut pending: Option<String> = None;
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        match byte {
            // A string literal holds no call. Backslash escapes are honoured because
            // ClickHouse honours them, and the differential check has already made sure the
            // two readings of this text agree on what is code.
            b'\'' => {
                i = skip_quoted_text(bytes, i, byte, true);
                pending = None;
            }
            // A quoted name can still be called: `` `file`('/etc/passwd') `` is `file(...)`.
            b'"' | b'`' => {
                let end = skip_quoted_text(bytes, i, byte, true);
                let inner = &bytes[(i + 1).min(end)..end.saturating_sub(1)];
                // Both quotes are ASCII, so each is one `char` and doubling it is exact.
                let single = (byte as char).to_string();
                let doubled = format!("{single}{single}");
                pending = Some(String::from_utf8_lossy(inner).replace(&doubled, &single));
                i = end;
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                i = bytes[i + 2..]
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .map_or(bytes.len(), |offset| i + 2 + offset + 1);
                pending = None;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                i = find_bytes(&bytes[i + 2..], b"*/")
                    .map_or(bytes.len(), |offset| i + 2 + offset + 2);
                pending = None;
            }
            b'(' => {
                if let Some(name) = pending.take() {
                    names.push(name);
                }
                i += 1;
            }
            _ if byte.is_ascii_whitespace() => i += 1,
            _ if is_name_byte(byte) => {
                let start = i;
                while i < bytes.len() && is_name_byte(bytes[i]) {
                    i += 1;
                }
                pending = Some(String::from_utf8_lossy(&bytes[start..i]).into_owned());
            }
            _ => {
                pending = None;
                i += 1;
            }
        }
    }
    names
}

/// Readonly rules for one set expression, applied to every `SetExpr` the walk reaches, so a
/// write cannot hide below the top level: `SELECT ... INTO` creates a table, and an
/// `INSERT` / `UPDATE` / `DELETE` / `MERGE` in place of a query body is a data-modifying
/// CTE. Skipped entirely by depth-only walks (see [`WalkRuleSet`]).
fn ensure_set_expr_readonly(expr: &SetExpr) -> Result<()> {
    match expr {
        SetExpr::Select(select) if select.into.is_some() => Err(QdxError::ReadOnlyViolation(
            "SELECT ... INTO creates a table and is not permitted in readonly mode".into(),
        )),
        SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => {
            Err(QdxError::ReadOnlyViolation(
                "data-modifying CTEs (INSERT/UPDATE/DELETE/MERGE) are not permitted in readonly mode"
                    .into(),
            ))
        }
        _ => Ok(()),
    }
}

/// Final segment of a (possibly schema-qualified) function name. The tokenizer already
/// strips quoting, so `pg_catalog."PG_Sleep"` resolves to the ident `PG_Sleep`.
fn function_leaf_ident(name: &ObjectName) -> Option<&Ident> {
    match name.0.last()? {
        ObjectNamePart::Identifier(ident) => Some(ident),
        ObjectNamePart::Function(part) => Some(&part.name),
    }
}

/// True when `leaf` (compared ASCII-case-insensitively) names a function on the allow-list
/// of the dialect being walked.
fn is_allowed_function_leaf(leaf: &str) -> bool {
    walk_dialect()
        .allowed_functions()
        .iter()
        .any(|allowed| leaf.eq_ignore_ascii_case(allowed))
}

fn denied_function_error(name: impl std::fmt::Display) -> QdxError {
    QdxError::ReadOnlyViolation(format!(
        "function '{name}' is not on the readonly allow-list and is not permitted in readonly mode"
    ))
}

fn schema_qualified_function_error(name: &ObjectName, dialect: SqlDialect) -> QdxError {
    let how = if dialect.allows_catalog_qualifier() {
        " or calls qualified through pg_catalog"
    } else {
        ""
    };
    QdxError::ReadOnlyViolation(format!(
        "function '{name}' is schema-qualified; readonly mode permits only unqualified calls{how}"
    ))
}

/// True when `part` names the `pg_catalog` schema. An unquoted identifier folds to lower
/// case, so `PG_CATALOG` is `pg_catalog`; a quoted one is matched exactly, because
/// `"PG_CATALOG"` is a different schema that anyone with CREATE may define functions in.
fn is_pg_catalog_qualifier(part: &ObjectNamePart) -> bool {
    match part {
        ObjectNamePart::Identifier(ident) => match ident.quote_style {
            None => ident.value.eq_ignore_ascii_case("pg_catalog"),
            Some(_) => ident.value == "pg_catalog",
        },
        ObjectNamePart::Function(_) => false,
    }
}

/// True when `name` is an unqualified call (`count`) or, under a dialect that has one, a call
/// qualified through its builtin catalog (`pg_catalog.count`). PostgreSQL resolves every
/// builtin in `pg_catalog`, so both spellings are the same function; any other qualifier
/// (`public.lower`, `evil.count`) is a user-defined function, whatever allow-listed leaf it
/// shadows. SQLite resolves no qualified call to a builtin, so there only the unqualified
/// spelling is ever a builtin.
fn call_reaches_a_builtin(name: &ObjectName, dialect: SqlDialect) -> bool {
    match name.0.as_slice() {
        [_] => true,
        [qualifier, _] => dialect.allows_catalog_qualifier() && is_pg_catalog_qualifier(qualifier),
        _ => false,
    }
}

/// Fails closed: a function is permitted only when its leaf name is explicitly allow-listed
/// and the call is unqualified or qualified through the builtin catalog of the dialect.
/// Skipped entirely by walks that do not carry the function rules (see [`WalkRuleSet`]).
fn ensure_function_allowed(name: &ObjectName) -> Result<()> {
    if !walk_enforces_function_rules() {
        return Ok(());
    }
    let dialect = walk_dialect();
    let Some(leaf) = function_leaf_ident(name) else {
        return Err(denied_function_error("<unnamed function>"));
    };
    if !is_allowed_function_leaf(&leaf.value) {
        return Err(denied_function_error(name));
    }
    if !call_reaches_a_builtin(name, dialect) {
        return Err(schema_qualified_function_error(name, dialect));
    }
    Ok(())
}

/// What a walk of a parsed query refuses besides excess depth.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WalkRuleSet {
    /// The readonly rules on the structure of a statement: row-locking clauses,
    /// `SELECT ... INTO`, and data-modifying CTEs. Functions are left to [`Self::ReadOnly`].
    ReadOnlyStructure,
    /// Everything in [`Self::ReadOnlyStructure`] plus functions outside the allow-list of
    /// the dialect being walked.
    ReadOnly,
    /// Nothing but excess depth. Read-write policies may call any function and take row locks,
    /// yet their statements are still re-rendered with `Display`, a recursive traversal that
    /// needs the same bound the walker enforces for itself.
    Unrestricted,
}

/// The rules of a walk, and the dialect whose allow-list and literal forms they mean. Fixed
/// for the whole walk and consulted deep inside it, they are carried thread-locally for the
/// walk's duration instead of widening every walker signature.
#[derive(Clone, Copy, PartialEq, Eq)]
struct WalkRules {
    set: WalkRuleSet,
    dialect: SqlDialect,
}

thread_local! {
    static WALK_RULES: Cell<WalkRules> = const {
        Cell::new(WalkRules {
            set: WalkRuleSet::ReadOnly,
            dialect: SqlDialect::Postgres,
        })
    };
}

/// The structural readonly rules apply to every walk but the depth-only one, so a nested
/// `Query` meets them wherever the walk reaches it.
fn walk_enforces_structure_rules() -> bool {
    WALK_RULES.with(|rules| rules.get().set != WalkRuleSet::Unrestricted)
}

/// The function allow-list applies only to the full readonly walk.
fn walk_enforces_function_rules() -> bool {
    WALK_RULES.with(|rules| rules.get().set == WalkRuleSet::ReadOnly)
}

/// The dialect whose rules the walk in progress applies.
fn walk_dialect() -> SqlDialect {
    WALK_RULES.with(|rules| rules.get().dialect)
}

/// Restores the previous `WALK_RULES` when dropped, so a depth-only walk cannot leave the
/// thread permissive for the readonly walk that follows it.
struct WalkRulesGuard(WalkRules);

impl WalkRulesGuard {
    fn enter(set: WalkRuleSet, dialect: SqlDialect) -> Self {
        Self(WALK_RULES.with(|cell| cell.replace(WalkRules { set, dialect })))
    }
}

impl Drop for WalkRulesGuard {
    fn drop(&mut self) {
        WALK_RULES.with(|cell| cell.set(self.0));
    }
}

/// Advances the walk depth, refusing trees nested deeper than [`MAX_READONLY_WALK_DEPTH`].
fn enter_walk_depth(depth: u32) -> Result<u32> {
    let next = depth + 1;
    if next > MAX_READONLY_WALK_DEPTH {
        return Err(QdxError::ReadOnlyViolation(format!(
            "query nesting exceeds the readonly limit of {MAX_READONLY_WALK_DEPTH} levels"
        )));
    }
    Ok(next)
}

/// Recursively enforces the readonly rules everywhere a query can nest: CTEs, set operations,
/// projection items, FROM table factors (table function calls, JOIN/LATERAL subqueries),
/// WHERE, GROUP BY, HAVING, QUALIFY, ORDER BY, LIMIT/OFFSET, CASE, casts, nested expressions,
/// subqueries (`Expr::Subquery`, `Expr::Exists`, `IN (SELECT ...)`, function arguments),
/// window specifications, and pipe operators.
///
/// Every nested `Query` (a CTE body, a parenthesised set operand, a derived table, a scalar or
/// `EXISTS` subquery, an `IN (SELECT ...)`, a subquery argument, ...) passes through
/// `walk_query_functions` and `walk_set_expr_functions` again, so at every depth the walk
/// rejects all four things: dangerous or unknown functions of the dialect, row-locking clauses
/// (`FOR UPDATE`, `FOR SHARE`, ...), `SELECT ... INTO`, and data-modifying CTEs. None of them
/// can hide below the top level. [`ensure_query_readonly_in`] is this walk without the
/// function rules.
fn ensure_query_functions_safe_in(query: &Query, dialect: SqlDialect) -> Result<()> {
    let _previous = WalkRulesGuard::enter(WalkRuleSet::ReadOnly, dialect);
    walk_query_functions(query, 0)
}

/// The PostgreSQL-only form, kept for the tests that exercise these directly.
#[cfg(test)]
/// [`ensure_query_functions_safe_in`] with the rules of PostgreSQL.
fn ensure_query_functions_safe(query: &Query) -> Result<()> {
    ensure_query_functions_safe_in(query, SqlDialect::Postgres)
}

/// The walker's own depth error starts with this, by which [`ensure_query_depth_bounded_in`]
/// tells it apart from a literal refusal, which passes through unchanged.
const WALK_DEPTH_ERROR_PREFIX: &str = "query nesting exceeds";

/// Bounds the nesting of `query` to [`MAX_READONLY_WALK_DEPTH`] without applying the readonly
/// rules. The depth error is reported as a `Query` error because no readonly policy is in
/// play; a literal refusal holds under every policy and keeps its own form.
fn ensure_query_depth_bounded_in(query: &Query, dialect: SqlDialect) -> Result<()> {
    let _previous = WalkRulesGuard::enter(WalkRuleSet::Unrestricted, dialect);
    walk_query_functions(query, 0).map_err(|err| match err {
        QdxError::ReadOnlyViolation(message) if message.starts_with(WALK_DEPTH_ERROR_PREFIX) => {
            QdxError::Query(format!(
                "SQL query nesting exceeds the limit of {MAX_READONLY_WALK_DEPTH} levels"
            ))
        }
        other => other,
    })
}

/// The PostgreSQL-only form, kept for the tests that exercise these directly.
#[cfg(test)]
/// [`ensure_query_depth_bounded_in`] with the rules of PostgreSQL.
fn ensure_query_depth_bounded(query: &Query) -> Result<()> {
    ensure_query_depth_bounded_in(query, SqlDialect::Postgres)
}

fn walk_query_functions(query: &Query, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    ensure_clickhouse_query_plain(query)?;
    if walk_enforces_structure_rules() {
        ensure_no_locks(query)?;
        ensure_no_settings_clause(query)?;
    }
    if let Some(with) = &query.with {
        for Cte { query: cte_query, .. } in &with.cte_tables {
            walk_query_functions(cte_query, depth)?;
        }
    }
    walk_set_expr_functions(&query.body, depth)?;
    if let Some(order_by) = &query.order_by {
        walk_order_by_functions(order_by, depth)?;
    }
    if let Some(limit) = &query.limit_clause {
        walk_limit_clause_functions(limit, depth)?;
    }
    if let Some(quantity) = query.fetch.as_ref().and_then(|fetch| fetch.quantity.as_ref()) {
        walk_expr_functions(quantity, depth)?;
    }
    for setting in query.settings.iter().flatten() {
        walk_expr_functions(&setting.value, depth)?;
    }
    for pipe in &query.pipe_operators {
        walk_pipe_operator_functions(pipe, depth)?;
    }
    Ok(())
}

fn walk_order_by_functions(order_by: &OrderBy, depth: u32) -> Result<()> {
    if let OrderByKind::Expressions(exprs) = &order_by.kind {
        for expr in exprs {
            walk_order_by_expr_functions(expr, depth)?;
        }
    }
    if let Some(interpolate) = &order_by.interpolate
        && let Some(exprs) = &interpolate.exprs
    {
        for item in exprs {
            if let Some(expr) = &item.expr {
                walk_expr_functions(expr, depth)?;
            }
        }
    }
    Ok(())
}

fn walk_order_by_expr_functions(order_by: &OrderByExpr, depth: u32) -> Result<()> {
    walk_expr_functions(&order_by.expr, depth)?;
    if let Some(fill) = &order_by.with_fill {
        for expr in [&fill.from, &fill.to, &fill.step].into_iter().flatten() {
            walk_expr_functions(expr, depth)?;
        }
    }
    Ok(())
}

fn walk_limit_clause_functions(limit: &LimitClause, depth: u32) -> Result<()> {
    match limit {
        LimitClause::LimitOffset {
            limit,
            offset,
            limit_by,
        } => {
            if let Some(expr) = limit {
                walk_expr_functions(expr, depth)?;
            }
            if let Some(offset) = offset {
                walk_expr_functions(&offset.value, depth)?;
            }
            for expr in limit_by {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        LimitClause::OffsetCommaLimit { offset, limit } => {
            walk_expr_functions(offset, depth)?;
            walk_expr_functions(limit, depth)
        }
    }
}

/// Pipe operators are not PostgreSQL syntax, but the walker stays exhaustive so no AST node
/// holding an expression is ever skipped.
fn walk_pipe_operator_functions(pipe: &PipeOperator, depth: u32) -> Result<()> {
    match pipe {
        PipeOperator::Limit { expr, offset } => {
            walk_expr_functions(expr, depth)?;
            if let Some(offset) = offset {
                walk_expr_functions(offset, depth)?;
            }
        }
        PipeOperator::Where { expr } => walk_expr_functions(expr, depth)?,
        PipeOperator::OrderBy { exprs } => {
            for expr in exprs {
                walk_order_by_expr_functions(expr, depth)?;
            }
        }
        PipeOperator::Select { exprs } | PipeOperator::Extend { exprs } => {
            for item in exprs {
                walk_select_item_functions(item, depth)?;
            }
        }
        PipeOperator::Set { assignments } => {
            for assignment in assignments {
                walk_expr_functions(&assignment.value, depth)?;
            }
        }
        PipeOperator::Aggregate {
            full_table_exprs,
            group_by_expr,
        } => {
            for item in full_table_exprs.iter().chain(group_by_expr) {
                walk_expr_with_alias_functions(&item.expr, depth)?;
            }
        }
        PipeOperator::TableSample { sample } => walk_table_sample_functions(sample, depth)?,
        PipeOperator::Union { queries, .. }
        | PipeOperator::Intersect { queries, .. }
        | PipeOperator::Except { queries, .. } => {
            for query in queries {
                walk_query_functions(query, depth)?;
            }
        }
        PipeOperator::Call { function, .. } => walk_function_functions(function, depth)?,
        PipeOperator::Pivot {
            aggregate_functions,
            value_source,
            ..
        } => {
            for item in aggregate_functions {
                walk_expr_with_alias_functions(item, depth)?;
            }
            walk_pivot_value_source_functions(value_source, depth)?;
        }
        PipeOperator::Join(join) => walk_join_functions(join, depth)?,
        PipeOperator::Drop { .. }
        | PipeOperator::As { .. }
        | PipeOperator::Rename { .. }
        | PipeOperator::Unpivot { .. } => {}
    }
    Ok(())
}

fn walk_set_expr_functions(set_expr: &SetExpr, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    if walk_enforces_structure_rules() {
        ensure_set_expr_readonly(set_expr)?;
    }
    match set_expr {
        SetExpr::Select(select) => walk_select_functions(select, depth),
        SetExpr::Query(inner) => walk_query_functions(inner, depth),
        SetExpr::SetOperation { left, right, .. } => {
            walk_set_expr_functions(left, depth)?;
            walk_set_expr_functions(right, depth)
        }
        SetExpr::Values(values) => {
            for row in &values.rows {
                for expr in &row.content {
                    walk_expr_functions(expr, depth)?;
                }
            }
            Ok(())
        }
        // `TABLE name` carries no callable expressions. The data-modifying forms are a whole
        // `INSERT` / `UPDATE` / `DELETE` / `MERGE` in place of a query body (a data-modifying
        // CTE): the readonly rules above refuse it, and a depth-only walk leaves it alone.
        SetExpr::Table(_)
        | SetExpr::Insert(_)
        | SetExpr::Update(_)
        | SetExpr::Delete(_)
        | SetExpr::Merge(_) => Ok(()),
    }
}

fn walk_select_functions(select: &Select, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    ensure_clickhouse_select_plain(select)?;
    ensure_no_optimizer_hints(select)?;
    if let Some(Distinct::On(exprs)) = &select.distinct {
        for expr in exprs {
            walk_expr_functions(expr, depth)?;
        }
    }
    if let Some(TopQuantity::Expr(expr)) = select.top.as_ref().and_then(|top| top.quantity.as_ref())
    {
        walk_expr_functions(expr, depth)?;
    }
    for item in &select.projection {
        walk_select_item_functions(item, depth)?;
    }
    for table in &select.from {
        walk_table_with_joins_functions(table, depth)?;
    }
    for view in &select.lateral_views {
        walk_expr_functions(&view.lateral_view, depth)?;
    }
    for expr in [&select.prewhere, &select.selection, &select.having, &select.qualify]
        .into_iter()
        .flatten()
    {
        walk_expr_functions(expr, depth)?;
    }
    for connect_by in &select.connect_by {
        match connect_by {
            ConnectByKind::ConnectBy { relationships, .. } => {
                for expr in relationships {
                    walk_expr_functions(expr, depth)?;
                }
            }
            ConnectByKind::StartWith { condition, .. } => {
                walk_expr_functions(condition, depth)?;
            }
        }
    }
    match &select.group_by {
        GroupByExpr::All(_) => {}
        GroupByExpr::Expressions(exprs, _) => {
            for expr in exprs {
                walk_expr_functions(expr, depth)?;
            }
        }
    }
    for expr in &select.cluster_by {
        walk_expr_functions(expr, depth)?;
    }
    for expr in &select.distribute_by {
        walk_expr_functions(expr, depth)?;
    }
    for order_by in &select.sort_by {
        walk_order_by_expr_functions(order_by, depth)?;
    }
    for definition in &select.named_window {
        if let NamedWindowExpr::WindowSpec(spec) = &definition.1 {
            walk_window_spec_functions(spec, depth)?;
        }
    }
    Ok(())
}

fn walk_select_item_functions(item: &SelectItem, depth: u32) -> Result<()> {
    match item {
        SelectItem::UnnamedExpr(expr)
        | SelectItem::ExprWithAlias { expr, .. }
        | SelectItem::ExprWithAliases { expr, .. } => walk_expr_functions(expr, depth),
        SelectItem::QualifiedWildcard(kind, options) => {
            if let SelectItemQualifiedWildcardKind::Expr(expr) = kind {
                walk_expr_functions(expr, depth)?;
            }
            walk_wildcard_options_functions(options, depth)
        }
        SelectItem::Wildcard(options) => walk_wildcard_options_functions(options, depth),
    }
}

fn walk_wildcard_options_functions(options: &WildcardAdditionalOptions, depth: u32) -> Result<()> {
    if let Some(replace) = &options.opt_replace {
        for item in &replace.items {
            walk_expr_functions(&item.expr, depth)?;
        }
    }
    Ok(())
}

fn walk_table_with_joins_functions(table: &TableWithJoins, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    walk_table_factor_functions(&table.relation, depth)?;
    for join in &table.joins {
        walk_join_functions(join, depth)?;
    }
    Ok(())
}

fn walk_join_functions(join: &Join, depth: u32) -> Result<()> {
    walk_table_factor_functions(&join.relation, depth)?;
    let constraint = match &join.join_operator {
        JoinOperator::Join(constraint)
        | JoinOperator::Inner(constraint)
        | JoinOperator::Left(constraint)
        | JoinOperator::LeftOuter(constraint)
        | JoinOperator::Right(constraint)
        | JoinOperator::RightOuter(constraint)
        | JoinOperator::FullOuter(constraint)
        | JoinOperator::CrossJoin(constraint)
        | JoinOperator::Semi(constraint)
        | JoinOperator::LeftSemi(constraint)
        | JoinOperator::RightSemi(constraint)
        | JoinOperator::Anti(constraint)
        | JoinOperator::LeftAnti(constraint)
        | JoinOperator::RightAnti(constraint)
        | JoinOperator::StraightJoin(constraint) => constraint,
        JoinOperator::AsOf {
            match_condition,
            constraint,
            ..
        } => {
            walk_expr_functions(match_condition, depth)?;
            constraint
        }
        JoinOperator::CrossApply
        | JoinOperator::OuterApply
        | JoinOperator::ArrayJoin
        | JoinOperator::LeftArrayJoin
        | JoinOperator::InnerArrayJoin => return Ok(()),
    };
    walk_join_constraint_functions(constraint, depth)
}

fn walk_join_constraint_functions(constraint: &JoinConstraint, depth: u32) -> Result<()> {
    match constraint {
        JoinConstraint::On(expr) => walk_expr_functions(expr, depth),
        JoinConstraint::Using(_)
        | JoinConstraint::UsingAlias(_, _)
        | JoinConstraint::Natural
        | JoinConstraint::None => Ok(()),
    }
}

fn walk_table_factor_functions(table: &TableFactor, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    match table {
        TableFactor::Table {
            name,
            args,
            with_hints,
            version,
            json_path,
            sample,
            ..
        } => {
            ensure_table_name_is_not_a_source(name)?;
            ensure_table_name_is_not_a_file(name)?;
            // `FROM pg_ls_dir('.')` parses as a table name followed by call arguments, and
            // so does every ClickHouse table function (`FROM s3('https://…')`).
            if args.is_some() {
                ensure_function_not_forbidden(name)?;
                ensure_function_allowed(name)?;
            }
            if let Some(args) = args {
                walk_function_args_functions(&args.args, depth)?;
                for setting in args.settings.iter().flatten() {
                    walk_expr_functions(&setting.value, depth)?;
                }
            }
            for hint in with_hints {
                walk_expr_functions(hint, depth)?;
            }
            if let Some(version) = version {
                walk_table_version_functions(version, depth)?;
            }
            if let Some(path) = json_path {
                walk_json_path_functions(path, depth)?;
            }
            if let Some(sample) = sample {
                walk_table_sample_kind_functions(sample, depth)?;
            }
            Ok(())
        }
        TableFactor::Derived {
            subquery, sample, ..
        } => {
            walk_query_functions(subquery, depth)?;
            if let Some(sample) = sample {
                walk_table_sample_kind_functions(sample, depth)?;
            }
            Ok(())
        }
        TableFactor::TableFunction { expr, .. } => walk_expr_functions(expr, depth),
        TableFactor::Function { name, args, .. } => {
            ensure_function_not_forbidden(name)?;
            ensure_function_allowed(name)?;
            walk_function_args_functions(args, depth)
        }
        TableFactor::UNNEST { array_exprs, .. } => {
            for expr in array_exprs {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        // JSON_TABLE / OPENJSON column definitions only hold data types and literal paths.
        TableFactor::JsonTable { json_expr, .. }
        | TableFactor::OpenJsonTable { json_expr, .. } => walk_expr_functions(json_expr, depth),
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => walk_table_with_joins_functions(table_with_joins, depth),
        TableFactor::Pivot {
            table,
            aggregate_functions,
            value_column,
            value_source,
            default_on_null,
            ..
        } => {
            walk_table_factor_functions(table, depth)?;
            for item in aggregate_functions {
                walk_expr_with_alias_functions(item, depth)?;
            }
            for expr in value_column {
                walk_expr_functions(expr, depth)?;
            }
            walk_pivot_value_source_functions(value_source, depth)?;
            if let Some(expr) = default_on_null {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        TableFactor::Unpivot {
            table,
            value,
            columns,
            ..
        } => {
            walk_table_factor_functions(table, depth)?;
            walk_expr_functions(value, depth)?;
            for item in columns {
                walk_expr_with_alias_functions(item, depth)?;
            }
            Ok(())
        }
        TableFactor::UnpivotExpr { expression, .. } => walk_expr_functions(expression, depth),
        TableFactor::MatchRecognize {
            table,
            partition_by,
            order_by,
            measures,
            symbols,
            ..
        } => {
            walk_table_factor_functions(table, depth)?;
            for expr in partition_by {
                walk_expr_functions(expr, depth)?;
            }
            for item in order_by {
                walk_order_by_expr_functions(item, depth)?;
            }
            for measure in measures {
                walk_expr_functions(&measure.expr, depth)?;
            }
            for symbol in symbols {
                walk_expr_functions(&symbol.definition, depth)?;
            }
            Ok(())
        }
        TableFactor::XmlTable {
            namespaces,
            row_expression,
            passing,
            columns,
            ..
        } => {
            for namespace in namespaces {
                walk_expr_functions(&namespace.uri, depth)?;
            }
            walk_expr_functions(row_expression, depth)?;
            for argument in &passing.arguments {
                walk_expr_functions(&argument.expr, depth)?;
            }
            for column in columns {
                if let XmlTableColumnOption::NamedInfo {
                    path,
                    default,
                    ..
                } = &column.option
                {
                    for expr in [path, default].into_iter().flatten() {
                        walk_expr_functions(expr, depth)?;
                    }
                }
            }
            Ok(())
        }
        TableFactor::SemanticView {
            dimensions,
            metrics,
            facts,
            where_clause,
            ..
        } => {
            for expr in dimensions.iter().chain(metrics).chain(facts) {
                walk_expr_functions(expr, depth)?;
            }
            if let Some(expr) = where_clause {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_table_version_functions(version: &TableVersion, depth: u32) -> Result<()> {
    match version {
        TableVersion::ForSystemTimeAsOf(expr)
        | TableVersion::TimestampAsOf(expr)
        | TableVersion::VersionAsOf(expr)
        | TableVersion::Function(expr) => walk_expr_functions(expr, depth),
        TableVersion::Changes { changes, at, end } => {
            walk_expr_functions(changes, depth)?;
            walk_expr_functions(at, depth)?;
            if let Some(end) = end {
                walk_expr_functions(end, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_table_sample_kind_functions(sample: &TableSampleKind, depth: u32) -> Result<()> {
    match sample {
        TableSampleKind::BeforeTableAlias(sample)
        | TableSampleKind::AfterTableAlias(sample) => walk_table_sample_functions(sample, depth),
    }
}

fn walk_table_sample_functions(sample: &TableSample, depth: u32) -> Result<()> {
    if let Some(quantity) = &sample.quantity {
        walk_expr_functions(&quantity.value, depth)?;
    }
    if let Some(bucket) = &sample.bucket
        && let Some(on) = &bucket.on
    {
        walk_expr_functions(on, depth)?;
    }
    if let Some(offset) = &sample.offset {
        walk_expr_functions(offset, depth)?;
    }
    Ok(())
}

fn walk_pivot_value_source_functions(source: &PivotValueSource, depth: u32) -> Result<()> {
    match source {
        PivotValueSource::List(items) => {
            for item in items {
                walk_expr_with_alias_functions(item, depth)?;
            }
            Ok(())
        }
        PivotValueSource::Any(order_by) => {
            for item in order_by {
                walk_order_by_expr_functions(item, depth)?;
            }
            Ok(())
        }
        PivotValueSource::Subquery(query) => walk_query_functions(query, depth),
    }
}

fn walk_expr_with_alias_functions(item: &ExprWithAlias, depth: u32) -> Result<()> {
    walk_expr_functions(&item.expr, depth)
}

fn walk_function_functions(function: &Function, depth: u32) -> Result<()> {
    ensure_function_not_forbidden(&function.name)?;
    ensure_function_allowed(&function.name)?;
    walk_object_name_functions(&function.name, depth)?;
    walk_function_arguments_functions(&function.parameters, depth)?;
    walk_function_arguments_functions(&function.args, depth)?;
    for order_by in &function.within_group {
        walk_order_by_expr_functions(order_by, depth)?;
    }
    if let Some(filter) = &function.filter {
        walk_expr_functions(filter, depth)?;
    }
    if let Some(over) = &function.over {
        walk_window_type_functions(over, depth)?;
    }
    Ok(())
}

/// Walks the segments of an object name; identifier-generating name parts embed a call.
fn walk_object_name_functions(name: &ObjectName, depth: u32) -> Result<()> {
    for part in &name.0 {
        if let ObjectNamePart::Function(part) = part {
            ensure_leaf_not_forbidden(&part.name)?;
            if walk_enforces_function_rules() && !is_allowed_function_leaf(&part.name.value) {
                return Err(denied_function_error(&part.name.value));
            }
            walk_function_args_functions(&part.args, depth)?;
        }
    }
    Ok(())
}

fn walk_function_arguments_functions(args: &FunctionArguments, depth: u32) -> Result<()> {
    match args {
        FunctionArguments::None => Ok(()),
        FunctionArguments::Subquery(query) => walk_query_functions(query, depth),
        FunctionArguments::List(list) => {
            for arg in &list.args {
                walk_function_arg_functions(arg, depth)?;
            }
            for clause in &list.clauses {
                walk_function_argument_clause_functions(clause, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_function_args_functions(args: &[FunctionArg], depth: u32) -> Result<()> {
    for arg in args {
        walk_function_arg_functions(arg, depth)?;
    }
    Ok(())
}

fn walk_function_arg_functions(arg: &FunctionArg, depth: u32) -> Result<()> {
    match arg {
        FunctionArg::Named { arg, .. } => walk_function_arg_expr_functions(arg, depth),
        FunctionArg::ExprNamed { name, arg, .. } => {
            walk_expr_functions(name, depth)?;
            walk_function_arg_expr_functions(arg, depth)
        }
        FunctionArg::Unnamed(arg) => walk_function_arg_expr_functions(arg, depth),
    }
}

fn walk_function_arg_expr_functions(arg: &FunctionArgExpr, depth: u32) -> Result<()> {
    match arg {
        FunctionArgExpr::Expr(expr) => walk_expr_functions(expr, depth),
        FunctionArgExpr::QualifiedWildcard(_) | FunctionArgExpr::Wildcard => Ok(()),
        FunctionArgExpr::WildcardWithOptions(options) => {
            walk_wildcard_options_functions(options, depth)
        }
    }
}

fn walk_function_argument_clause_functions(
    clause: &FunctionArgumentClause,
    depth: u32,
) -> Result<()> {
    match clause {
        FunctionArgumentClause::Where(expr) | FunctionArgumentClause::Limit(expr) => {
            walk_expr_functions(expr, depth)
        }
        FunctionArgumentClause::Having(bound) => walk_expr_functions(&bound.1, depth),
        FunctionArgumentClause::OrderBy(order_by) => {
            for item in order_by {
                walk_order_by_expr_functions(item, depth)?;
            }
            Ok(())
        }
        FunctionArgumentClause::JsonReturningClause(returning) => {
            walk_data_type_functions(&returning.data_type, depth)
        }
        // Null treatment, overflow, separator, and JSON null clauses hold no expressions.
        FunctionArgumentClause::IgnoreOrRespectNulls(_)
        | FunctionArgumentClause::OnOverflow(_)
        | FunctionArgumentClause::Separator(_)
        | FunctionArgumentClause::JsonNullClause(_) => Ok(()),
    }
}

fn walk_window_type_functions(window: &WindowType, depth: u32) -> Result<()> {
    match window {
        WindowType::WindowSpec(spec) => walk_window_spec_functions(spec, depth),
        // A named window reference; its specification is visited via `Select::named_window`.
        WindowType::NamedWindow(_) => Ok(()),
    }
}

fn walk_window_spec_functions(spec: &WindowSpec, depth: u32) -> Result<()> {
    for expr in &spec.partition_by {
        walk_expr_functions(expr, depth)?;
    }
    for order_by in &spec.order_by {
        walk_order_by_expr_functions(order_by, depth)?;
    }
    if let Some(frame) = &spec.window_frame {
        for bound in [Some(&frame.start_bound), frame.end_bound.as_ref()]
            .into_iter()
            .flatten()
        {
            walk_window_frame_bound_functions(bound, depth)?;
        }
    }
    Ok(())
}

fn walk_window_frame_bound_functions(bound: &WindowFrameBound, depth: u32) -> Result<()> {
    match bound {
        WindowFrameBound::CurrentRow => Ok(()),
        WindowFrameBound::Preceding(expr) | WindowFrameBound::Following(expr) => {
            if let Some(expr) = expr {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_in_target_functions(target: &InTarget, depth: u32) -> Result<()> {
    match target {
        InTarget::List(exprs) => {
            for expr in exprs {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        InTarget::Subquery(query) => walk_query_functions(query, depth),
        InTarget::Unnest(expr) => walk_expr_functions(expr, depth),
        InTarget::Table { name, args } => {
            if args.is_some() {
                ensure_function_allowed(name)?;
            }
            if let Some(args) = args {
                walk_function_args_functions(args, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_access_expr_functions(access: &AccessExpr, depth: u32) -> Result<()> {
    match access {
        AccessExpr::Dot(expr) => walk_expr_functions(expr, depth),
        AccessExpr::Subscript(subscript) => walk_subscript_functions(subscript, depth),
    }
}

fn walk_subscript_functions(subscript: &Subscript, depth: u32) -> Result<()> {
    match subscript {
        Subscript::Index { index } => walk_expr_functions(index, depth),
        Subscript::Slice {
            lower_bound,
            upper_bound,
            stride,
        } => {
            for expr in [lower_bound, upper_bound, stride].into_iter().flatten() {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_json_path_functions(path: &JsonPath, depth: u32) -> Result<()> {
    for elem in &path.path {
        match elem {
            JsonPathElem::Dot { .. } => {}
            JsonPathElem::Bracket { key } | JsonPathElem::ColonBracket { key } => {
                walk_expr_functions(key, depth)?;
            }
        }
    }
    Ok(())
}

/// Data types only embed expressions in a handful of composite forms; the remaining
/// variants are primitives or column-definition bearing types that PostgreSQL rejects
/// as cast targets before anything is planned.
fn walk_data_type_functions(data_type: &DataType, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    match data_type {
        DataType::Enum(members, _) => {
            for member in members {
                if let EnumMember::NamedValue(_, expr) = member {
                    walk_expr_functions(expr, depth)?;
                }
            }
        }
        DataType::Zerofill(inner)
        | DataType::Collate(inner, _)
        | DataType::Nullable(inner)
        | DataType::LowCardinality(inner) => walk_data_type_functions(inner, depth)?,
        DataType::Array(elem) => walk_array_elem_type_functions(elem, depth)?,
        DataType::Map(key, value, _) => {
            walk_data_type_functions(key, depth)?;
            walk_data_type_functions(value, depth)?;
        }
        DataType::Tuple(fields) | DataType::Struct(fields, _) => {
            for field in fields {
                walk_struct_field_functions(field, depth)?;
            }
        }
        DataType::Union(fields) => {
            for field in fields {
                walk_data_type_functions(&field.field_type, depth)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn walk_array_elem_type_functions(elem: &ArrayElemTypeDef, depth: u32) -> Result<()> {
    match elem {
        ArrayElemTypeDef::None => Ok(()),
        ArrayElemTypeDef::AngleBracket(inner)
        | ArrayElemTypeDef::SquareBracket(inner, _)
        | ArrayElemTypeDef::Parenthesis(inner)
        | ArrayElemTypeDef::ParenthesisNotNull(inner)
        | ArrayElemTypeDef::Qualified(inner, _) => walk_data_type_functions(inner, depth),
    }
}

fn walk_struct_field_functions(field: &StructField, depth: u32) -> Result<()> {
    walk_data_type_functions(&field.field_type, depth)?;
    for option in field.options.iter().flatten() {
        walk_sql_option_functions(option, depth)?;
    }
    Ok(())
}

fn walk_sql_option_functions(option: &SqlOption, depth: u32) -> Result<()> {
    match option {
        SqlOption::KeyValue { value, .. } => walk_expr_functions(value, depth),
        SqlOption::Partition { for_values, .. } => {
            for expr in for_values {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        SqlOption::Clustered(_)
        | SqlOption::Ident(_)
        | SqlOption::Comment(_)
        | SqlOption::TableSpace(_)
        | SqlOption::NamedParenthesizedList(_) => Ok(()),
    }
}

/// True for a tag PostgreSQL accepts on a dollar-quoted string: empty, or a letter or
/// underscore followed by letters, digits, and underscores.
fn is_valid_dollar_quote_tag(tag: &str) -> bool {
    let Some((first, rest)) = tag.as_bytes().split_first() else {
        return true;
    };
    (first.is_ascii_alphabetic() || *first == b'_')
        && rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// Fails closed on a parsed dollar-quoted literal of a dialect that has no such strings, or
/// whose tag is not one PostgreSQL can read back the same way.
///
/// PostgreSQL ends the tag at the first `$`, so a tag containing `$` (or any other character
/// outside [`is_valid_dollar_quote_tag`]) was produced by a more permissive lexer and describes
/// a different string than the server will see. And under a dialect without dollar-quoted
/// strings the engine reads `$tag$abc$tag$` as the name of a parameter, never as text: what the
/// parser took for a literal would run as an unbound parameter, and a write using it would
/// silently store NULL. Judged in every walk, so it holds under read-write policies too; the
/// pre-parse guard [`ensure_no_dollar_quote_tag_differential_in`] refuses ambiguous text before
/// it is ever parsed, which makes this the second line behind it.
fn ensure_dollar_quoted_tags_valid_in(value: &SqlValue, dialect: SqlDialect) -> Result<()> {
    let SqlValue::DollarQuotedString(DollarQuotedString { tag, .. }) = value else {
        return Ok(());
    };
    if !dialect.lexicon().dollar_quoted_strings {
        return Err(QdxError::ReadOnlyViolation(
            "dollar-quoted strings ($$...$$, $tag$...$tag$) are PostgreSQL syntax and are not \
             valid for this dialect, which reads them as parameter names; write the text as a \
             quoted string literal ('...') instead"
                .into(),
        ));
    }
    if let Some(tag) = tag
        && !is_valid_dollar_quote_tag(tag)
    {
        return Err(QdxError::ReadOnlyViolation(format!(
            "dollar-quoted string has a tag PostgreSQL could lex differently ({tag:?}); the \
             tag must be empty or contain only letters, digits, and underscores"
        )));
    }
    Ok(())
}

/// The PostgreSQL-only form, kept for the tests that exercise these directly.
#[cfg(test)]
/// [`ensure_dollar_quoted_tags_valid_in`] for PostgreSQL.
fn ensure_dollar_quoted_tags_valid(value: &SqlValue) -> Result<()> {
    ensure_dollar_quoted_tags_valid_in(value, SqlDialect::Postgres)
}

fn walk_expr_functions(expr: &Expr, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    match expr {
        // Leaves without nested expressions.
        Expr::Identifier(_)
        | Expr::CompoundIdentifier(_)
        | Expr::TypedString(_)
        | Expr::Wildcard(_)
        | Expr::QualifiedWildcard(_, _) => Ok(()),
        // `MATCH (cols) AGAINST (value)`: descend into `match_value` so a function call inside
        // AGAINST cannot slip past the readonly allow-list.
        Expr::MatchAgainst {
            columns: _,
            match_value,
            opt_search_modifier: _,
        } => {
            if let sqlparser::ast::Value::SingleQuotedString(_) = &match_value.value {
                Ok(())
            } else {
                ensure_dollar_quoted_tags_valid_in(match_value, walk_dialect())
            }
        }
        // A literal holds no nested expression, but its dollar-quote form is judged here, in
        // every walk: see [`ensure_dollar_quoted_tags_valid_in`].
        Expr::Value(value) => ensure_dollar_quoted_tags_valid_in(value, walk_dialect()),

        Expr::IsFalse(inner)
        | Expr::IsNotFalse(inner)
        | Expr::IsTrue(inner)
        | Expr::IsNotTrue(inner)
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::IsUnknown(inner)
        | Expr::IsNotUnknown(inner)
        | Expr::Nested(inner)
        | Expr::OuterJoin(inner)
        | Expr::Prior(inner) => walk_expr_functions(inner, depth),

        Expr::IsJson { expr, .. }
        | Expr::IsNormalized { expr, .. }
        | Expr::UnaryOp { expr, .. }
        | Expr::Extract { expr, .. }
        | Expr::Ceil { expr, .. }
        | Expr::Floor { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Prefixed { value: expr, .. }
        | Expr::Named { expr, .. } => walk_expr_functions(expr, depth),

        Expr::IsDistinctFrom(left, right)
        | Expr::IsNotDistinctFrom(left, right)
        | Expr::BinaryOp { left, right, .. }
        | Expr::AnyOp { left, right, .. }
        | Expr::AllOp { left, right, .. }
        | Expr::AtTimeZone {
            timestamp: left,
            time_zone: right,
        } => {
            walk_expr_functions(left, depth)?;
            walk_expr_functions(right, depth)
        }

        Expr::CompoundFieldAccess {
            root,
            access_chain,
        } => {
            walk_expr_functions(root, depth)?;
            for access in access_chain {
                walk_access_expr_functions(access, depth)?;
            }
            Ok(())
        }
        Expr::JsonAccess { value, path } => {
            walk_expr_functions(value, depth)?;
            walk_json_path_functions(path, depth)
        }
        Expr::In { expr, target, .. } => {
            walk_expr_functions(expr, depth)?;
            walk_in_target_functions(target, depth)
        }
        Expr::Between { expr, low, high, .. } => {
            walk_expr_functions(expr, depth)?;
            walk_expr_functions(low, depth)?;
            walk_expr_functions(high, depth)
        }
        Expr::Like {
            expr,
            pattern,
            escape_char,
            ..
        }
        | Expr::ILike {
            expr,
            pattern,
            escape_char,
            ..
        }
        | Expr::SimilarTo {
            expr,
            pattern,
            escape_char,
            ..
        } => {
            walk_expr_functions(expr, depth)?;
            walk_expr_functions(pattern, depth)?;
            if let Some(escape) = escape_char {
                walk_expr_functions(escape, depth)?;
            }
            Ok(())
        }
        Expr::RLike { expr, pattern, .. } => {
            walk_expr_functions(expr, depth)?;
            walk_expr_functions(pattern, depth)
        }
        Expr::Convert { expr, styles, .. } => {
            walk_expr_functions(expr, depth)?;
            for style in styles {
                walk_expr_functions(style, depth)?;
            }
            Ok(())
        }
        Expr::Cast { expr, data_type, .. } => {
            walk_expr_functions(expr, depth)?;
            walk_data_type_functions(data_type, depth)
        }
        Expr::Position { expr, r#in } => {
            walk_expr_functions(expr, depth)?;
            walk_expr_functions(r#in, depth)
        }
        Expr::Substring {
            expr,
            substring_from,
            substring_for,
            ..
        } => {
            walk_expr_functions(expr, depth)?;
            for part in [substring_from, substring_for].into_iter().flatten() {
                walk_expr_functions(part, depth)?;
            }
            Ok(())
        }
        Expr::Trim {
            trim_what,
            expr,
            trim_characters,
            ..
        } => {
            if let Some(what) = trim_what {
                walk_expr_functions(what, depth)?;
            }
            walk_expr_functions(expr, depth)?;
            if let Some(characters) = trim_characters {
                for character in characters {
                    walk_expr_functions(character, depth)?;
                }
            }
            Ok(())
        }
        Expr::Overlay {
            expr,
            overlay_what,
            overlay_from,
            overlay_for,
        } => {
            walk_expr_functions(expr, depth)?;
            walk_expr_functions(overlay_what, depth)?;
            walk_expr_functions(overlay_from, depth)?;
            if let Some(overlay_for) = overlay_for {
                walk_expr_functions(overlay_for, depth)?;
            }
            Ok(())
        }
        Expr::Function(function) => walk_function_functions(function, depth),
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            if let Some(operand) = operand {
                walk_expr_functions(operand, depth)?;
            }
            for case_when in conditions {
                walk_expr_functions(&case_when.condition, depth)?;
                walk_expr_functions(&case_when.result, depth)?;
            }
            if let Some(else_result) = else_result {
                walk_expr_functions(else_result, depth)?;
            }
            Ok(())
        }
        Expr::Exists { subquery, .. } => walk_query_functions(subquery, depth),
        Expr::Subquery(subquery) => walk_query_functions(subquery, depth),
        Expr::GroupingSets(groups) | Expr::Cube(groups) | Expr::Rollup(groups) => {
            for group in groups {
                for expr in group {
                    walk_expr_functions(expr, depth)?;
                }
            }
            Ok(())
        }
        Expr::Tuple(items) => {
            for expr in items {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        Expr::Struct { values, fields } => {
            for expr in values {
                walk_expr_functions(expr, depth)?;
            }
            for field in fields {
                walk_struct_field_functions(field, depth)?;
            }
            Ok(())
        }
        Expr::Dictionary(fields) => {
            for field in fields {
                walk_expr_functions(&field.value, depth)?;
            }
            Ok(())
        }
        Expr::Map(map) => {
            for entry in &map.entries {
                walk_expr_functions(&entry.key, depth)?;
                walk_expr_functions(&entry.value, depth)?;
            }
            Ok(())
        }
        Expr::Array(array) => {
            for expr in &array.elem {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        Expr::Interval(interval) => walk_expr_functions(&interval.value, depth),
        Expr::Lambda(lambda) => walk_expr_functions(&lambda.body, depth),
        Expr::MemberOf(member_of) => {
            walk_expr_functions(&member_of.value, depth)?;
            walk_expr_functions(&member_of.array, depth)
        }
    }
}

/// Parsed and policy-validated MongoDB command.
#[derive(Debug, Clone, PartialEq)]
pub enum MongoCommand {
    Find {
        collection: String,
        filter: serde_json::Map<String, Value>,
        projection: Option<serde_json::Map<String, Value>>,
        sort: Option<serde_json::Map<String, Value>>,
        limit: Option<u64>,
        skip: Option<u64>,
    },
    Aggregate {
        collection: String,
        pipeline: Vec<Value>,
    },
    Count {
        collection: String,
        filter: serde_json::Map<String, Value>,
    },
    Distinct {
        collection: String,
        field: String,
        filter: serde_json::Map<String, Value>,
    },
    InsertOne {
        collection: String,
        document: serde_json::Map<String, Value>,
    },
    UpdateOne {
        collection: String,
        filter: serde_json::Map<String, Value>,
        update: serde_json::Map<String, Value>,
    },
    UpdateMany {
        collection: String,
        filter: serde_json::Map<String, Value>,
        update: serde_json::Map<String, Value>,
    },
    DeleteOne {
        collection: String,
        filter: serde_json::Map<String, Value>,
    },
    DeleteMany {
        collection: String,
        filter: serde_json::Map<String, Value>,
    },
}

impl MongoCommand {
    #[must_use]
    pub fn collection(&self) -> &str {
        match self {
            Self::Find { collection, .. }
            | Self::Aggregate { collection, .. }
            | Self::Count { collection, .. }
            | Self::Distinct { collection, .. }
            | Self::InsertOne { collection, .. }
            | Self::UpdateOne { collection, .. }
            | Self::UpdateMany { collection, .. }
            | Self::DeleteOne { collection, .. }
            | Self::DeleteMany { collection, .. } => collection,
        }
    }

    #[must_use]
    pub fn is_readonly(&self) -> bool {
        matches!(
            self,
            Self::Find { .. } | Self::Aggregate { .. } | Self::Count { .. } | Self::Distinct { .. }
        )
    }
}

/// Parses a JSON-encoded MongoDB command (`{"find": "...", "filter": {...}}`,
/// `{"aggregate": "...", "pipeline": [...]}`, etc.) and enforces [`ExecutionPolicy::readonly`].
/// Text longer than [`MAX_MONGO_INPUT_BYTES`] is refused before the JSON parser sees it.
pub fn parse_and_validate_mongo_command(
    input: &str,
    policy: &ExecutionPolicy,
) -> Result<MongoCommand> {
    let trimmed = input.trim();
    if trimmed.len() > MAX_MONGO_INPUT_BYTES {
        return Err(QdxError::Query(format!(
            "MongoDB command exceeds the input limit of {MAX_MONGO_INPUT_BYTES} bytes (found {})",
            trimmed.len()
        )));
    }
    if trimmed.is_empty() {
        return Err(QdxError::Query("MongoDB command must not be empty".into()));
    }

    let root: Value = serde_json::from_str(trimmed)
        .map_err(|err| QdxError::Query(format!("invalid MongoDB JSON command: {err}")))?;
    let obj = root
        .as_object()
        .ok_or_else(|| QdxError::Query("MongoDB command must be a JSON object".into()))?;

    let cmd = if let Some(coll) = obj.get("find").and_then(Value::as_str) {
        for option in MONGO_FIND_FORBIDDEN_OPTIONS {
            if obj
                .get(*option)
                .is_some_and(|value| !matches!(value, Value::Bool(false) | Value::Null))
            {
                return Err(QdxError::Query(format!(
                    "find option '{option}' is not supported: tailable cursors never terminate"
                )));
            }
        }
        let filter = optional_object(obj.get("filter"), "filter")?;
        let projection = optional_object_opt(obj.get("projection"), "projection")?;
        let sort = optional_object_opt(obj.get("sort"), "sort")?;
        if policy.readonly {
            ensure_mongo_js_free_map(&filter)?;
            for document in [&projection, &sort].into_iter().flatten() {
                ensure_mongo_js_free_map(document)?;
            }
        }
        MongoCommand::Find {
            collection: require_collection_name(coll)?,
            filter,
            projection,
            sort,
            limit: obj.get("limit").and_then(Value::as_u64),
            skip: obj.get("skip").and_then(Value::as_u64),
        }
    } else if let Some(coll) = obj.get("aggregate").and_then(Value::as_str) {
        let pipeline = obj
            .get("pipeline")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        // Never-terminating and administrative stages hang the request under any policy.
        ensure_pipeline_supported(&pipeline)?;
        if policy.readonly {
            validate_pipeline_readonly(&pipeline)?;
        }
        MongoCommand::Aggregate {
            collection: require_collection_name(coll)?,
            pipeline,
        }
    } else if let Some(coll) = obj.get("count").and_then(Value::as_str) {
        let filter = optional_object(obj.get("filter"), "filter")?;
        if policy.readonly {
            ensure_mongo_js_free_map(&filter)?;
        }
        MongoCommand::Count {
            collection: require_collection_name(coll)?,
            filter,
        }
    } else if let Some(coll) = obj.get("distinct").and_then(Value::as_str) {
        let field = obj
            .get("field")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .ok_or_else(|| QdxError::Query("'distinct' requires a non-empty 'field'".into()))?
            .to_string();
        let filter = optional_object(obj.get("filter"), "filter")?;
        if policy.readonly {
            ensure_mongo_js_free_map(&filter)?;
        }
        MongoCommand::Distinct {
            collection: require_collection_name(coll)?,
            field,
            filter,
        }
    } else if let Some(coll) = obj.get("insertOne").and_then(Value::as_str) {
        MongoCommand::InsertOne {
            collection: require_collection_name(coll)?,
            document: required_object(obj.get("document"), "document")?,
        }
    } else if let Some(coll) = obj.get("updateOne").and_then(Value::as_str) {
        MongoCommand::UpdateOne {
            collection: require_collection_name(coll)?,
            filter: optional_object(obj.get("filter"), "filter")?,
            update: required_object(obj.get("update"), "update")?,
        }
    } else if let Some(coll) = obj.get("updateMany").and_then(Value::as_str) {
        MongoCommand::UpdateMany {
            collection: require_collection_name(coll)?,
            filter: optional_object(obj.get("filter"), "filter")?,
            update: required_object(obj.get("update"), "update")?,
        }
    } else if let Some(coll) = obj.get("deleteOne").and_then(Value::as_str) {
        MongoCommand::DeleteOne {
            collection: require_collection_name(coll)?,
            filter: optional_object(obj.get("filter"), "filter")?,
        }
    } else if let Some(coll) = obj.get("deleteMany").and_then(Value::as_str) {
        MongoCommand::DeleteMany {
            collection: require_collection_name(coll)?,
            filter: optional_object(obj.get("filter"), "filter")?,
        }
    } else {
        return Err(QdxError::Query(
            "unsupported MongoDB command; expected one of: find, aggregate, count, distinct, insertOne, updateOne, updateMany, deleteOne, deleteMany"
                .into(),
        ));
    };

    if policy.readonly && !cmd.is_readonly() {
        return Err(QdxError::ReadOnlyViolation(
            "MongoDB write operations are not permitted in readonly mode".into(),
        ));
    }

    Ok(cmd)
}

fn require_collection_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        Err(QdxError::Query("collection name must not be empty".into()))
    } else {
        Ok(trimmed.to_string())
    }
}

fn optional_object(value: Option<&Value>, field: &str) -> Result<serde_json::Map<String, Value>> {
    match value {
        None | Some(Value::Null) => Ok(serde_json::Map::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err(QdxError::Query(format!("'{field}' must be a JSON object"))),
    }
}

fn optional_object_opt(
    value: Option<&Value>,
    field: &str,
) -> Result<Option<serde_json::Map<String, Value>>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => Ok(Some(map.clone())),
        Some(_) => Err(QdxError::Query(format!("'{field}' must be a JSON object"))),
    }
}

fn required_object(value: Option<&Value>, field: &str) -> Result<serde_json::Map<String, Value>> {
    match value {
        Some(Value::Object(map)) => Ok(map.clone()),
        _ => Err(QdxError::Query(format!(
            "'{field}' is required and must be a JSON object"
        ))),
    }
}

/// Validates a MongoDB filter object so `count_rows` and `find` reject JS execution in readonly mode.
pub fn validate_mongo_filter_readonly(
    filter: &serde_json::Map<String, Value>,
    policy: &ExecutionPolicy,
) -> Result<()> {
    if policy.readonly {
        ensure_mongo_js_free_map(filter)?;
    }
    Ok(())
}

fn has_mongo_js_map(map: &serde_json::Map<String, Value>) -> bool {
    find_mongo_js_in_map(map, 0).is_some()
}

/// Rejects a MongoDB document that carries server-side JavaScript at any depth.
fn ensure_mongo_js_free_map(map: &serde_json::Map<String, Value>) -> Result<()> {
    match find_mongo_js_in_map(map, 0) {
        None => Ok(()),
        Some(hazard) => Err(QdxError::ReadOnlyViolation(hazard.message())),
    }
}

/// Same check for any MongoDB value, including pipeline stages that are not objects.
fn ensure_mongo_js_free(value: &Value) -> Result<()> {
    match find_mongo_js(value, 0) {
        None => Ok(()),
        Some(hazard) => Err(QdxError::ReadOnlyViolation(hazard.message())),
    }
}

/// Server-side JavaScript construct found inside a MongoDB document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MongoJsHazard<'a> {
    /// A `$where` / `$function` / `$accumulator` operator key.
    Operator(&'a str),
    /// A `"lang": "js"` payload: the language switch used by `$function` / `$accumulator`.
    JavaScript,
    /// Nesting exceeded [`MAX_MONGO_WALK_DEPTH`]; rejected rather than risk the stack.
    TooDeep,
}

impl MongoJsHazard<'_> {
    fn message(self) -> String {
        match self {
            Self::Operator(op) => format!(
                "MongoDB '{op}' executes server-side JavaScript and is not permitted in readonly mode"
            ),
            Self::JavaScript => {
                "MongoDB JavaScript payloads (\"lang\": \"js\") are not permitted in readonly mode"
                    .to_string()
            }
            Self::TooDeep => {
                "MongoDB document nesting exceeds the readonly validation depth limit".to_string()
            }
        }
    }
}

/// Scans every object key and array element below `value` for JavaScript operators or a
/// `"lang": "js"` switch.
fn find_mongo_js(value: &Value, depth: u32) -> Option<MongoJsHazard<'_>> {
    if depth > MAX_MONGO_WALK_DEPTH {
        return Some(MongoJsHazard::TooDeep);
    }
    match value {
        Value::Object(map) => find_mongo_js_in_map(map, depth),
        Value::Array(items) => items
            .iter()
            .find_map(|item| find_mongo_js(item, depth + 1)),
        _ => None,
    }
}

fn find_mongo_js_in_map<'a>(
    map: &'a serde_json::Map<String, Value>,
    depth: u32,
) -> Option<MongoJsHazard<'a>> {
    if depth > MAX_MONGO_WALK_DEPTH {
        return Some(MongoJsHazard::TooDeep);
    }
    map.iter().find_map(|(key, value)| {
        if MONGO_JS_OPERATORS.contains(&key.as_str()) {
            return Some(MongoJsHazard::Operator(key));
        }
        if key == MONGO_JS_LANG_KEY
            && matches!(value, Value::String(lang) if lang.eq_ignore_ascii_case("js"))
        {
            return Some(MongoJsHazard::JavaScript);
        }
        find_mongo_js(value, depth + 1)
    })
}

/// Invokes `check` for every stage operator in `stages` together with its body, including the
/// sub-pipelines nested inside `$lookup` / `$unionWith` / `$facet`, so no stage can hide behind
/// an operator the callers do not model.
fn walk_pipeline_stages(
    stages: &[Value],
    check: &mut impl FnMut(&str, &Value) -> Result<()>,
) -> Result<()> {
    for stage in stages {
        let Some(map) = stage.as_object() else {
            return Err(QdxError::Query(
                "each aggregation pipeline stage must be a JSON object".into(),
            ));
        };
        for (op, body) in map {
            check(op, body)?;
            if op == "$lookup" || op == "$unionWith" {
                if let Some(sub) = body.get("pipeline").and_then(Value::as_array) {
                    walk_pipeline_stages(sub, check)?;
                }
            } else if op == "$facet"
                && let Some(facets) = body.as_object()
            {
                for facet_pipeline in facets.values() {
                    if let Some(arr) = facet_pipeline.as_array() {
                        walk_pipeline_stages(arr, check)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_pipeline_readonly(stages: &[Value]) -> Result<()> {
    for stage in stages {
        // Covers every nested object/array of the stage, including `$lookup` / `$facet`
        // sub-pipelines, so JS cannot hide behind an operator the walk below ignores.
        ensure_mongo_js_free(stage)?;
    }
    walk_pipeline_stages(stages, &mut |op, _body| {
        if op == "$out" || op == "$merge" || op == "$bulkWrite" {
            Err(QdxError::ReadOnlyViolation(format!(
                "aggregation stage '{op}' writes data and is not permitted in readonly mode"
            )))
        } else {
            Ok(())
        }
    })
}

/// True when `body` makes `op` reach outside the database the connection is bound to. Only
/// the document forms can carry a database: a `$out` document with a `"db"` key, a `$merge`
/// whose `"into"` document has one, and a `$lookup` / `$unionWith` / `$graphLookup` whose
/// `"from"` / `"coll"` document has one. The three reading stages know no `"db"` option of
/// their own, so a top-level `"db"` in their body counts as well. A bare collection name
/// (`{"$out": "x"}`, `{"$merge": {"into": "x"}}`, `{"$lookup": {"from": "x"}}`) and a
/// document without `"db"` target the database the aggregate runs against.
fn targets_another_database(op: &str, body: &Value) -> bool {
    let Some(document) = body.as_object() else {
        // A bare collection name (`{"$unionWith": "items"}`) stays in the connection's database.
        return false;
    };
    // The target of `op` when spelled as a document, `{ "db": ..., "coll": ... }`.
    let target_names_database = |key: &str| {
        document
            .get(key)
            .and_then(Value::as_object)
            .is_some_and(|target| target.contains_key("db"))
    };
    match op {
        "$out" => document.contains_key("db"),
        "$merge" => target_names_database("into"),
        "$lookup" | "$graphLookup" => {
            target_names_database("from") || document.contains_key("db")
        }
        "$unionWith" => target_names_database("coll") || document.contains_key("db"),
        "$bulkWrite" => {
            document.contains_key("db")
                || document.contains_key("ns")
                || document.contains_key("nsInfo")
        }
        _ => false,
    }
}

/// Rejects, whatever the policy, the stages no profile may run: the stages in
/// [`MONGO_FORBIDDEN_STAGES`] (a `$changeStream` cursor is tailable, so draining it never
/// returns and the pooled connection stays pinned), and any stage that targets another
/// database: a `$out` / `$merge` writing there or a `$lookup` / `$unionWith` /
/// `$graphLookup` reading there. Cross-database stages are refused even where writes are
/// allowed, because the policy only ever governs the connection's own database.
fn ensure_pipeline_supported(stages: &[Value]) -> Result<()> {
    walk_pipeline_stages(stages, &mut |op, body| {
        if MONGO_FORBIDDEN_STAGES.contains(&op) {
            return Err(QdxError::Query(format!(
                "aggregation stage '{op}' is not supported: it never terminates or exposes server-wide state"
            )));
        }
        if targets_another_database(op, body) {
            return Err(QdxError::Query(format!(
                "aggregation stage '{op}' may not target another database: remove the 'db' \
                 field from its target"
            )));
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------------------
// Redis command policy
//
// A Redis "query" is a batch of line-delimited commands. The batch is parsed once, into
// argument lists, and those lists are what gets executed: nothing is re-rendered or spliced
// afterwards, so the text that was validated and the bytes that reach the server cannot
// disagree. The same table drives [`parse_and_validate_redis_commands`] (what may run) and
// [`classify_redis`] (how a batch is labelled), so the two cannot drift apart.
// ---------------------------------------------------------------------------------------

/// Redis commands a readonly policy may run, matched case-insensitively against the command
/// name. `OBJECT` and `MEMORY` are reads only for some subcommands and live in
/// [`REDIS_READONLY_SUBCOMMANDS`] instead.
///
/// Every other command is refused under readonly and is never a `SafeRead`, known or not: a
/// read that is missing here (`SORT`, `DUMP`, `GETDEL`, ...) only costs convenience, whereas a
/// write that slipped in would run under a readonly profile. `KEYS` is left out on purpose: it
/// walks the whole keyspace in one blocking step, so `SCAN` is the read offered instead.
const REDIS_READONLY_COMMANDS: &[&str] = &[
    "PING",
    "ECHO",
    "INFO",
    "DBSIZE",
    "TIME",
    "TYPE",
    "TTL",
    "PTTL",
    "EXPIRETIME",
    "PEXPIRETIME",
    "EXISTS",
    "GET",
    "MGET",
    "STRLEN",
    "GETRANGE",
    "SUBSTR",
    "HGET",
    "HMGET",
    "HGETALL",
    "HKEYS",
    "HVALS",
    "HLEN",
    "HEXISTS",
    "HSCAN",
    "LRANGE",
    "LLEN",
    "LINDEX",
    "LPOS",
    "SMEMBERS",
    "SCARD",
    "SISMEMBER",
    "SMISMEMBER",
    "SSCAN",
    "ZRANGE",
    "ZREVRANGE",
    "ZRANGEBYSCORE",
    "ZREVRANGEBYSCORE",
    "ZCARD",
    "ZCOUNT",
    "ZSCORE",
    "ZRANK",
    "ZREVRANK",
    "ZSCAN",
    "XLEN",
    "XRANGE",
    "XREVRANGE",
    "XINFO",
    "SCAN",
    "BITCOUNT",
    "GETBIT",
    "PFCOUNT",
    "GEOPOS",
    "GEODIST",
    "GEOSEARCH",
    "JSON.GET",
    "JSON.TYPE",
    "JSON.OBJKEYS",
    "JSON.OBJLEN",
    "JSON.ARRLEN",
    "JSON.STRLEN",
];

/// Commands that only read for the subcommands listed here (`OBJECT ENCODING key`), matched
/// case-insensitively. Any other subcommand is treated as a write.
const REDIS_READONLY_SUBCOMMANDS: &[(&str, &[&str])] = &[
    ("OBJECT", &["ENCODING", "IDLETIME", "FREQ", "REFCOUNT"]),
    ("MEMORY", &["USAGE", "STATS", "DOCTOR"]),
];

/// Commands that delete every key, stop or reconfigure the server, or run server-side code.
/// `FUNCTION` belongs with `SCRIPT` / `EVAL` / `FCALL`: loading a function runs its Lua.
const REDIS_DESTRUCTIVE_COMMANDS: &[&str] = &[
    "FLUSHDB",
    "FLUSHALL",
    "SHUTDOWN",
    "DEBUG",
    "SWAPDB",
    "MIGRATE",
    "RESTORE",
    "MODULE",
    "SCRIPT",
    "FUNCTION",
    "EVAL",
    "EVALSHA",
    "EVAL_RO",
    "EVALSHA_RO",
    "FCALL",
    "FCALL_RO",
    "SLAVEOF",
    "REPLICAOF",
    "FAILOVER",
];

/// Administrative commands of which only some subcommands change anything (`CONFIG SET`).
/// Those subcommands are `Destructive`; every other one is still never a safe read, because
/// `CONFIG GET` and `ACL GETUSER` hand out server settings and credential hashes.
const REDIS_DESTRUCTIVE_SUBCOMMANDS: &[(&str, &[&str])] = &[
    ("CONFIG", &["GET", "SET", "RESETSTAT", "REWRITE"]),
    (
        "ACL",
        &[
            "GETUSER",
            "LIST",
            "LOG",
            "SETUSER",
            "DELUSER",
            "SETPASS",
            "CREATEUSER",
            "LOAD",
            "SAVE",
        ],
    ),
];

/// The standard data writes. They are refused under readonly and rated `Mutating` exactly like
/// an unrecognised command; the table only lets a known write be named in its hazard.
const REDIS_WRITE_COMMANDS: &[&str] = &[
    "SET", "MSET", "DEL", "UNLINK", "HSET", "HDEL", "LPUSH", "RPUSH", "LPOP", "RPOP", "SADD",
    "SREM", "ZADD", "ZREM", "EXPIRE", "PEXPIRE", "PERSIST", "RENAME", "RENAMENX", "INCR", "DECR",
    "INCRBY", "DECRBY", "APPEND", "XADD", "XDEL", "XTRIM", "SELECT",
];

/// Longest a command name is quoted in a hazard or error message. The name is caller text and
/// may be arbitrarily long; the message that reports it stays short.
const MAX_REDIS_COMMAND_LABEL_CHARS: usize = 64;

/// The command `name` as it is quoted back to the caller: uppercased and cut to
/// [`MAX_REDIS_COMMAND_LABEL_CHARS`].
fn redis_command_label(name: &str) -> String {
    let upper = name.to_ascii_uppercase();
    match upper.char_indices().nth(MAX_REDIS_COMMAND_LABEL_CHARS) {
        Some((cut, _)) => format!("{}…", &upper[..cut]),
        None => upper,
    }
}

/// Risk of one parsed Redis command, judged by its name and, for `OBJECT`, `MEMORY`, `CONFIG`
/// and `ACL`, by its subcommand.
///
/// [`parse_and_validate_redis_commands`] and [`classify_redis`] both go by this function, so a
/// batch the classifier calls a read is exactly one the executor runs. The Redis driver asks it
/// too, to tell which commands may leave the shared connection in a changed state.
#[must_use]
pub fn redis_command_risk(command: &[String]) -> QueryRiskLevel {
    let Some(first) = command.first() else {
        return QueryRiskLevel::Mutating;
    };
    let name = first.to_ascii_uppercase();
    let subcommand = command.get(1).map(|arg| arg.to_ascii_uppercase());
    let subcommand_of = |table: &[(&str, &[&str])]| {
        table.iter().any(|(command, subcommands)| {
            *command == name
                && subcommand
                    .as_deref()
                    .is_some_and(|sub| subcommands.contains(&sub))
        })
    };

    if REDIS_DESTRUCTIVE_COMMANDS.contains(&name.as_str())
        || subcommand_of(REDIS_DESTRUCTIVE_SUBCOMMANDS)
    {
        return QueryRiskLevel::Destructive;
    }
    if subcommand_of(REDIS_READONLY_SUBCOMMANDS) || REDIS_READONLY_COMMANDS.contains(&name.as_str())
    {
        return QueryRiskLevel::SafeRead;
    }
    QueryRiskLevel::Mutating
}

/// Whitespace that separates the arguments of a Redis command line: the ASCII set `redis-cli`
/// splits on. Any other whitespace (a non-breaking space, for one) belongs to the argument.
fn is_redis_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\x0B' | '\x0C' | '\r')
}

/// Whether a line of a Redis command batch carries no command: blank, or a comment, which
/// starts with `#` or `//` once leading whitespace is removed (as in `redis-cli`; a `#` in the
/// middle of a line is part of an argument).
pub(crate) fn is_redis_comment_line(line: &str) -> bool {
    let line = line.trim_start_matches(is_redis_space);
    line.is_empty() || line.starts_with('#') || line.starts_with("//")
}

/// Hex digit value of `byte`, or `None` when it is not one.
fn redis_hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn redis_unterminated_quote(quote: char) -> QdxError {
    QdxError::Query(format!(
        "invalid Redis command: unterminated {quote} quote (a quoted argument must close on the same line)"
    ))
}

/// Parses one line of a Redis command batch into its arguments, the way `redis-cli` splits
/// them: arguments are separated by ASCII whitespace, `'...'` is taken literally with no
/// escapes, and inside `"..."` a backslash escapes `"` and `\`, is `\n`, `\r`, `\t`, `\b`,
/// `\a`, or `\xHH` for an ASCII byte, and is otherwise dropped. Text that touches, quoted or
/// not, forms one argument. A quote that does not close before the end of the line is refused,
/// so a command can never run on past the line it was read from.
pub(crate) fn parse_redis_command_line(line: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut current = String::new();
    // Whether an argument is open: an empty pair of quotes is an argument of its own.
    let mut open = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            _ if is_redis_space(ch) => {
                if open {
                    args.push(std::mem::take(&mut current));
                    open = false;
                }
            }
            '\'' => {
                open = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(literal) => current.push(literal),
                        None => return Err(redis_unterminated_quote('\'')),
                    }
                }
            }
            '"' => {
                open = true;
                loop {
                    let escaped = match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(escaped) => escaped,
                            None => return Err(redis_unterminated_quote('"')),
                        },
                        Some(literal) => {
                            current.push(literal);
                            continue;
                        }
                        None => return Err(redis_unterminated_quote('"')),
                    };
                    match escaped {
                        'n' => current.push('\n'),
                        'r' => current.push('\r'),
                        't' => current.push('\t'),
                        'b' => current.push('\u{8}'),
                        'a' => current.push('\u{7}'),
                        'x' => {
                            let high = chars.next().and_then(|c| u8::try_from(c as u32).ok());
                            let low = chars.next().and_then(|c| u8::try_from(c as u32).ok());
                            let byte = high
                                .and_then(redis_hex_digit)
                                .zip(low.and_then(redis_hex_digit))
                                .map(|(high, low)| high * 16 + low)
                                .ok_or_else(|| {
                                    QdxError::Query(
                                        "invalid Redis command: '\\x' must be followed by two hex digits"
                                            .into(),
                                    )
                                })?;
                            if byte >= 0x80 {
                                return Err(QdxError::Query(
                                    "invalid Redis command: '\\xHH' escapes only cover ASCII \
                                     bytes; write other characters as UTF-8 text"
                                        .into(),
                                ));
                            }
                            current.push(char::from(byte));
                        }
                        other => current.push(other),
                    }
                }
            }
            literal => {
                open = true;
                current.push(literal);
            }
        }
    }
    if open {
        args.push(current);
    }
    Ok(args)
}

/// Parses a batch of line-delimited Redis commands, one command per line, skipping blank and
/// comment lines. Only the text's shape is checked here; see
/// [`parse_and_validate_redis_commands`] for the policy.
fn parse_redis_command_batch(query: &str) -> Result<Vec<Vec<String>>> {
    let mut commands = Vec::new();
    for line in query.lines() {
        if is_redis_comment_line(line) {
            continue;
        }
        commands.push(parse_redis_command_line(line)?);
    }
    Ok(commands)
}

/// Parses a batch of line-delimited Redis commands and enforces [`ExecutionPolicy::readonly`].
/// Returns the argument list of each command, which is exactly what the driver sends.
///
/// Under a readonly policy at most [`MAX_READONLY_STATEMENTS`] commands may run and every one
/// of them has to be a read ([`REDIS_READONLY_COMMANDS`], or a reading subcommand of `OBJECT`
/// or `MEMORY`). `KEYS` and `SELECT` are refused with a message that says what to do instead;
/// any other command, known or not, is refused as well. Text longer than
/// [`MAX_REDIS_INPUT_BYTES`] is refused before it is parsed.
pub fn parse_and_validate_redis_commands(
    query: &str,
    policy: &ExecutionPolicy,
) -> Result<Vec<Vec<String>>> {
    // Checked on the raw input and trimmed of argument whitespace only afterwards: padding
    // cannot keep an oversized batch under the byte cap, and an unquoted argument that ends in
    // a non-breaking space keeps that character, as it does for `redis-cli`.
    if query.len() > MAX_REDIS_INPUT_BYTES {
        return Err(QdxError::Query(format!(
            "Redis command batch exceeds the input limit of {MAX_REDIS_INPUT_BYTES} bytes (found {})",
            query.len()
        )));
    }
    let trimmed = query.trim_matches(is_redis_space);
    if trimmed.is_empty() {
        return Err(QdxError::Query(
            "Redis command batch must not be empty".into(),
        ));
    }

    let commands = parse_redis_command_batch(trimmed)?;
    if commands.is_empty() {
        return Err(QdxError::Query(
            "Redis command batch contains no commands".into(),
        ));
    }

    if policy.readonly {
        if commands.len() > MAX_READONLY_STATEMENTS {
            return Err(QdxError::ReadOnlyViolation(format!(
                "readonly mode permits at most {MAX_READONLY_STATEMENTS} commands per query (found {})",
                commands.len()
            )));
        }
        for command in &commands {
            if redis_command_risk(command) == QueryRiskLevel::SafeRead {
                continue;
            }
            let name = command[0].to_ascii_uppercase();
            return Err(match name.as_str() {
                "KEYS" => QdxError::ReadOnlyViolation(
                    "KEYS scans the whole keyspace in one blocking step and is not permitted in \
                     readonly mode; use SCAN instead, e.g. 'SCAN 0 MATCH <pattern> COUNT 100'"
                        .into(),
                ),
                "SELECT" => QdxError::ReadOnlyViolation(
                    "SELECT would move this connection to another database and is not permitted \
                     in readonly mode; open the connection on that database instead"
                        .into(),
                ),
                _ => QdxError::ReadOnlyViolation(format!(
                    "Redis command '{}' is not a permitted read and is refused in readonly mode",
                    redis_command_label(&name)
                )),
            });
        }
    }

    Ok(commands)
}

/// Classifies a batch of line-delimited Redis commands.
///
/// Fails closed: only a command in [`REDIS_READONLY_COMMANDS`], or a reading subcommand of
/// `OBJECT` / `MEMORY`, is a `SafeRead`. `KEYS` is flagged as a blocking keyspace scan, the
/// commands in [`REDIS_DESTRUCTIVE_COMMANDS`] are `Destructive`, and every other command,
/// known or not, is `Mutating`. A batch that does not parse (or is too large to be parsed) is
/// classified from the bare first word of each line, so a destructive command is still flagged,
/// and is never a read.
fn classify_redis(query: &str, hazards: &mut Vec<QueryHazard>) -> (QueryRiskLevel, String) {
    // Trimmed of argument whitespace only, exactly as the executor trims the batch.
    let trimmed = query.trim_matches(is_redis_space);
    // An empty editor is no command at all (the executor refuses it), as in `classify_sql`.
    if trimmed.is_empty() {
        return (QueryRiskLevel::SafeRead, "GET".into());
    }

    let too_large = trimmed.len() > MAX_REDIS_INPUT_BYTES;
    let parsed = if too_large {
        None
    } else {
        parse_redis_command_batch(trimmed).ok()
    };
    // Not parsed: fall back to the first whitespace-delimited word of every command line.
    let commands: Vec<Vec<String>> = match &parsed {
        Some(commands) => commands.clone(),
        None => trimmed
            .lines()
            .filter(|line| !is_redis_comment_line(line))
            .map(|line| {
                vec![
                    line.trim_start_matches(is_redis_space)
                        .split(is_redis_space)
                        .next()
                        .unwrap_or_default()
                        .to_string(),
                ]
            })
            .collect(),
    };

    let mut max_risk = QueryRiskLevel::SafeRead;
    let mut primary_verb = "GET".to_string();
    for command in &commands {
        let name = command.first().map(String::as_str).unwrap_or_default();
        let label = redis_command_label(name);
        let risk = redis_command_risk(command);
        match risk {
            QueryRiskLevel::SafeRead => {}
            QueryRiskLevel::Destructive => push_hazard(
                hazards,
                "redis_destructive",
                format!(
                    "Redis command '{label}' deletes data server-wide, reconfigures the server, \
                     or runs server-side code"
                ),
                QueryRiskLevel::Destructive,
            ),
            QueryRiskLevel::Mutating => {
                let (code, message) = match name.to_ascii_uppercase().as_str() {
                    "KEYS" => (
                        "redis_blocking_scan",
                        "KEYS scans the whole keyspace in one blocking step and can stall the \
                         server; use SCAN instead"
                            .to_string(),
                    ),
                    "SELECT" => (
                        "redis_select",
                        "SELECT moves this connection to another database".to_string(),
                    ),
                    "CONFIG" => (
                        "redis_admin_config",
                        "CONFIG reads or changes server configuration and is never a safe read"
                            .to_string(),
                    ),
                    "ACL" => (
                        "redis_admin_acl",
                        "ACL reads or changes user credentials and permissions and is never a \
                         safe read"
                            .to_string(),
                    ),
                    _ if REDIS_WRITE_COMMANDS.contains(&name.to_ascii_uppercase().as_str()) => (
                        "redis_write",
                        format!("Redis write command '{label}' modifies keys"),
                    ),
                    _ => (
                        "redis_unknown_command",
                        format!(
                            "Unrecognized Redis command '{label}': it cannot be verified as a \
                             safe read"
                        ),
                    ),
                };
                push_hazard(hazards, code, message, QueryRiskLevel::Mutating);
            }
        }
        if risk >= max_risk {
            max_risk = risk;
            primary_verb = label;
        }
    }

    if parsed.is_none() {
        if max_risk == QueryRiskLevel::SafeRead {
            max_risk = QueryRiskLevel::Mutating;
        }
        push_hazard(
            hazards,
            if too_large {
                "redis_input_too_large"
            } else {
                "unparsable_redis"
            },
            if too_large {
                "Redis command batch is too large to be verified as a safe read"
            } else {
                "Redis command batch has a line that does not parse (an unterminated quote or a \
                 malformed escape), so it cannot be verified as a safe read"
            },
            QueryRiskLevel::Mutating,
        );
    }

    (max_risk, primary_verb)
}

/// Escapes the glob metacharacters of `literal` (`\`, `*`, `?`, `[` and `]`), so that a key
/// prefix used as the `MATCH` pattern of a `SCAN` is matched as itself and never as a pattern.
#[must_use]
pub fn redis_glob_escape(literal: &str) -> String {
    let mut out = String::with_capacity(literal.len());
    for ch in literal.chars() {
        if matches!(ch, '\\' | '*' | '?' | '[' | ']') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Renders `arg` so that [`parse_and_validate_redis_commands`] reads it back as exactly one
/// argument holding `arg` again: bare when nothing in it needs quoting, otherwise `"..."` with
/// backslash escapes. This is the parser's inverse, and the only way qdx puts a server-supplied
/// name (a key prefix from the schema tree) into a command, so such a name can never end its
/// argument and append a command of its own.
#[must_use]
pub fn redis_quote_arg(arg: &str) -> String {
    // Whitespace of any kind is quoted, although only the ASCII set separates arguments: the
    // ends of a batch are trimmed of ASCII whitespace, and a line that starts with `#` or `//`
    // is a comment, so both would otherwise change what the argument means.
    let needs_quoting = arg.is_empty()
        || arg.starts_with('#')
        || arg.starts_with("//")
        || arg
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\'') || ch.is_ascii_control());
    if !needs_quoting {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            control if control.is_ascii_control() => {
                out.push_str(&format!("\\x{:02x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{DriverKind, EnvironmentTag, TlsMode};
    use chrono::Utc;

    fn test_profile(readonly: bool) -> ConnectionProfile {
        let now = Utc::now();
        ConnectionProfile {
            name: "test".into(),
            driver: DriverKind::Postgres,
            env: EnvironmentTag::Local,
            readonly,
            show_all_databases: false,
            host: "localhost".into(),
            port: Some(5432),
            database: Some("app".into()),
            username: Some("app".into()),
            tls_mode: TlsMode::Prefer,
            secret_key: "key".into(),
            remote: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn sql_readonly_allows_select_and_cte_and_blocks_mutations() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        assert!(
            validate_sql_statements(
                "SELECT 1; WITH c AS (SELECT * FROM users) SELECT * FROM c;",
                &policy
            )
            .is_ok()
        );
        assert!(matches!(
            validate_sql_statements("DELETE FROM users", &policy),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        assert!(matches!(
            validate_sql_statements(
                "WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted",
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        assert!(matches!(
            validate_sql_statements("SELECT * INTO backup_users FROM users", &policy),
            Err(QdxError::ReadOnlyViolation(_))
        ));
    }

    #[test]
    fn mongo_readonly_allows_find_and_blocks_out_merge_even_nested() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        assert!(
            parse_and_validate_mongo_command(
                r#"{"find": "orders", "filter": {"status": "paid"}, "limit": 20}"#,
                &policy
            )
            .is_ok()
        );
        assert!(matches!(
            parse_and_validate_mongo_command(
                r#"{"aggregate": "orders", "pipeline": [{"$out": "archive"}]}"#,
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        assert!(matches!(
            parse_and_validate_mongo_command(
                r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$merge": "target"}], "as": "items"}}]}"#,
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        assert!(matches!(
            parse_and_validate_mongo_command(
                r#"{"deleteOne": "orders", "filter": {"_id": 1}}"#,
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
    }

    #[test]
    fn mcp_policy_always_readonly_and_enforces_clamps() {
        let ro = test_profile(true);
        let p1 = ExecutionPolicy::for_mcp(&ro, Some(50_000), Some(1_000));
        assert!(p1.readonly);
        assert_eq!(p1.max_rows, MCP_HARD_MAX_ROWS);

        let rw = test_profile(false);
        let p2 = ExecutionPolicy::for_mcp(&rw, None, None);
        assert!(p2.readonly);
        assert_eq!(p2.max_rows, MCP_DEFAULT_MAX_ROWS);

        let p3 = ExecutionPolicy::for_mcp(&rw, Some(25), None);
        assert!(p3.readonly);
        assert_eq!(p3.max_rows, 25);
    }

    #[test]
    fn mongo_blocks_where_and_function_in_readonly() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        assert!(matches!(
            parse_and_validate_mongo_command(
                r#"{"find": "users", "filter": {"$where": "sleep(100)"}}"#,
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        assert!(matches!(
            parse_and_validate_mongo_command(
                r#"{"aggregate": "users", "pipeline": [{"$match": {"$expr": {"$function": {"body": "function(){}", "args": [], "lang": "js"}}}}]}"#,
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
    }

    #[test]
    fn classify_query_detects_safe_mutating_and_destructive_queries() {
        let safe = classify_query(
            DriverKind::Postgres,
            "SELECT id FROM users",
            EnvironmentTag::Prod,
        );
        assert_eq!(safe.risk, QueryRiskLevel::SafeRead);
        assert!(!safe.requires_typed_confirmation);

        let local_upd = classify_query(
            DriverKind::Postgres,
            "UPDATE users SET active = false WHERE id = 1",
            EnvironmentTag::Local,
        );
        assert_eq!(local_upd.risk, QueryRiskLevel::Mutating);
        assert!(!local_upd.requires_typed_confirmation);

        let prod_upd = classify_query(
            DriverKind::Postgres,
            "UPDATE users SET active = false WHERE id = 1",
            EnvironmentTag::Prod,
        );
        assert_eq!(prod_upd.risk, QueryRiskLevel::Mutating);
        assert!(prod_upd.requires_typed_confirmation);

        let del_all = classify_query(
            DriverKind::Postgres,
            "DELETE FROM users",
            EnvironmentTag::Local,
        );
        assert_eq!(del_all.risk, QueryRiskLevel::Destructive);
        assert!(del_all.requires_typed_confirmation);

        let mongo_del = classify_query(
            DriverKind::Mongo,
            r#"{"deleteMany": "orders", "filter": {}}"#,
            EnvironmentTag::Local,
        );
        assert_eq!(mongo_del.risk, QueryRiskLevel::Destructive);
        assert!(mongo_del.requires_typed_confirmation);
    }

    #[test]
    fn validate_sql_where_clause_accepts_predicates_and_rejects_injection() {
        assert!(validate_sql_where_clause("active = true AND age > 18").is_ok());
        assert!(validate_sql_where_clause("WHERE active = true;").is_ok());
        assert!(validate_sql_where_clause("AND status = 'active'").is_ok());
        assert!(validate_sql_where_clause("1 = 1; DROP TABLE users").is_err());
    }

    #[test]
    fn build_sql_browse_query_handles_flexible_inputs_and_safety() {
        let target = "\"public\".\"account_activations\"";

        // Empty filter
        let q = build_sql_browse_query(target, None, None, 100, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" LIMIT 101 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // Bare predicate (no WHERE)
        let q = build_sql_browse_query(target, Some("status = 'active'"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE status = 'active' LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // Explicit WHERE + trailing semicolon
        let q = build_sql_browse_query(target, Some("WHERE status = 'active';"), None, 50, 0)
            .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE status = 'active' LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // Leading AND / OR
        let q = build_sql_browse_query(target, Some("AND id > 10"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE id > 10 LIMIT 51 OFFSET 0"
        );
        let q = build_sql_browse_query(target, Some("OR id = 1"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE id = 1 LIMIT 51 OFFSET 0"
        );

        // ORDER BY only
        let q = build_sql_browse_query(target, Some("ORDER BY id DESC"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" ORDER BY id DESC LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // Predicate + ORDER BY (merges without duplicating order_by arg)
        let q = build_sql_browse_query(
            target,
            Some("id > 5 ORDER BY id DESC"),
            Some("created_at ASC"),
            50,
            0,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE id > 5 ORDER BY id DESC LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // LIMIT only (sets has_user_limit)
        let q = build_sql_browse_query(target, Some("LIMIT 10"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" LIMIT 10"
        );
        assert!(q.has_user_limit);

        // Combined WHERE + ORDER BY + LIMIT + OFFSET
        let q = build_sql_browse_query(
            target,
            Some("WHERE id > 1 ORDER BY id DESC LIMIT 10 OFFSET 5;"),
            None,
            50,
            0,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE id > 1 ORDER BY id DESC LIMIT 10 OFFSET 5"
        );
        assert!(q.has_user_limit);

        // Column names starting with clause keywords must be treated as predicates
        let q = build_sql_browse_query(target, Some("limit = 5"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE limit = 5 LIMIT 51 OFFSET 0"
        );
        let q = build_sql_browse_query(target, Some("order_id = 1"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE order_id = 1 LIMIT 51 OFFSET 0"
        );
        let q = build_sql_browse_query(target, Some("where_clause = 'x'"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE where_clause = 'x' LIMIT 51 OFFSET 0"
        );

        // order_by merging when filter has no ORDER BY
        let q = build_sql_browse_query(
            target,
            Some("status = 'active'"),
            Some("ORDER BY created_at DESC;"),
            50,
            10,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE status = 'active' ORDER BY created_at DESC LIMIT 51 OFFSET 10"
        );

        // Full SELECT query
        let q = build_sql_browse_query(
            target,
            Some("SELECT id, email FROM users WHERE active = true;"),
            None,
            50,
            0,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT id, email FROM users WHERE active = true LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // Rejections: injection, writes, FOR UPDATE
        assert!(build_sql_browse_query(target, Some("1 = 1; DROP TABLE users"), None, 50, 0).is_err());
        assert!(build_sql_browse_query(target, Some("DELETE FROM users"), None, 50, 0).is_err());
        assert!(build_sql_browse_query(target, Some("id = 1 FOR UPDATE"), None, 50, 0).is_err());
    }

    #[test]
    fn parse_mongo_browse_filter_supports_strict_and_relaxed_syntax() {
        let strict = parse_mongo_browse_filter(r#"{"status": "active"}"#, true).unwrap();
        assert_eq!(strict["status"], Value::String("active".into()));

        let relaxed = parse_mongo_browse_filter("{ status: 'active', }", true).unwrap();
        assert_eq!(relaxed["status"], Value::String("active".into()));

        let unwrapped = parse_mongo_browse_filter("status: 'active'", true).unwrap();
        assert_eq!(unwrapped["status"], Value::String("active".into()));

        let eq = parse_mongo_browse_filter("status = 'active'", true).unwrap();
        assert_eq!(eq["status"], Value::String("active".into()));

        let eq_num = parse_mongo_browse_filter("count = 5", true).unwrap();
        assert_eq!(eq_num["count"], serde_json::json!(5));

        let op = parse_mongo_browse_filter("{ age: { $gt: 21 } }", true).unwrap();
        assert_eq!(op["age"]["$gt"], serde_json::json!(21));

        let sort = parse_mongo_browse_filter("created_at: -1", false).unwrap();
        assert_eq!(sort["created_at"], serde_json::json!(-1));

        assert!(parse_mongo_browse_filter(r#"{ $where: "this.a > 1" }"#, true).is_err());
    }

    #[test]
    fn sql_input_limits_reject_oversized_and_deeply_nested_text_before_parsing() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };

        // The byte cap and the nesting cap are inclusive.
        let at_cap = format!("SELECT '{}'", "a".repeat(MAX_SQL_INPUT_BYTES - "SELECT ''".len()));
        assert_eq!(at_cap.len(), MAX_SQL_INPUT_BYTES);
        assert!(check_sql_input_limits(&at_cap).is_ok());
        let at_depth = format!(
            "SELECT {}1{}",
            "(".repeat(MAX_SQL_PAREN_DEPTH),
            ")".repeat(MAX_SQL_PAREN_DEPTH)
        );
        assert!(check_sql_input_limits(&at_depth).is_ok());

        // Oversized text is refused by every entry point, before the parser ever sees it. It is
        // one byte past the cap in a non-whitespace character, so the raw and the trimmed text
        // both exceed it.
        let over_cap = format!(
            "SELECT '{}'",
            "a".repeat(MAX_SQL_INPUT_BYTES - "SELECT ''".len() + 1)
        );
        assert_eq!(over_cap.len(), MAX_SQL_INPUT_BYTES + 1);
        assert!(matches!(
            validate_sql_statements(&over_cap, &policy),
            Err(QdxError::Query(msg)) if msg.contains("input limit")
        ));
        assert!(matches!(
            validate_sql_where_clause(&over_cap),
            Err(QdxError::Query(msg)) if msg.contains("input limit")
        ));
        assert!(matches!(
            build_sql_browse_query("\"public\".\"users\"", Some(&over_cap), None, 50, 0),
            Err(QdxError::Query(msg)) if msg.contains("input limit")
        ));

        // One level past the cap is refused by the pre-parse guard (`Query`, not the readonly
        // walker's `ReadOnlyViolation`), so the recursive descent parser never runs on it.
        let too_deep = format!(
            "SELECT {}1{}",
            "(".repeat(MAX_SQL_PAREN_DEPTH + 1),
            ")".repeat(MAX_SQL_PAREN_DEPTH + 1)
        );
        assert!(matches!(
            validate_sql_statements(&too_deep, &policy),
            Err(QdxError::Query(msg)) if msg.contains("nesting exceeds the limit")
        ));
        assert!(matches!(
            check_sql_input_limits(&format!("SELECT {}", "[".repeat(MAX_SQL_PAREN_DEPTH + 1))),
            Err(QdxError::Query(_))
        ));
        let deep_filter = format!(
            "{}id = 1{}",
            "(".repeat(MAX_SQL_PAREN_DEPTH + 1),
            ")".repeat(MAX_SQL_PAREN_DEPTH + 1)
        );
        assert!(matches!(
            validate_sql_where_clause(&deep_filter),
            Err(QdxError::Query(_))
        ));
        assert!(matches!(
            build_sql_browse_query("\"public\".\"users\"", Some(&deep_filter), None, 50, 0),
            Err(QdxError::Query(_))
        ));

        // Classification parses arbitrary text; it must fall back instead of overflowing, and
        // text the pre-parse guard refuses can never be classified as a safe read.
        let classified = classify_query(DriverKind::Postgres, &too_deep, EnvironmentTag::Local);
        assert_eq!(classified.risk, QueryRiskLevel::Mutating);
        assert_eq!(
            classify_query(DriverKind::Postgres, &over_cap, EnvironmentTag::Local).risk,
            QueryRiskLevel::Mutating
        );

        // Parentheses inside strings, dollar-quoted strings, and comments are not nesting.
        let padding = "(".repeat(MAX_SQL_PAREN_DEPTH + 1);
        for sql in [
            format!("SELECT '{padding}'"),
            format!("SELECT \"{padding}\""),
            format!("SELECT $tag${padding}$tag$"),
            format!("SELECT $${padding}$$"),
            format!("SELECT 1 -- {padding}"),
            format!("SELECT 1 /* {padding} */"),
            "SELECT a$b$c WHERE id = $1".to_string(),
        ] {
            assert!(check_sql_input_limits(&sql).is_ok(), "{sql:.48}");
        }
    }

    #[test]
    fn readonly_function_allow_list_rejects_server_state_and_unknown_functions() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };

        // Server-state builtins, extension functions, and user-defined functions are refused.
        for sql in [
            "SELECT pg_promote()",
            "SELECT pg_checkpoint()",
            "SELECT pg_signal_backend(1, 'x')",
            "SELECT query_to_xmlschema('select 1', true, false, '')",
            "SELECT http_get('http://169.254.169.254/')",
            "SELECT pg_sleep(1)",
            "SELECT pg_catalog.pg_terminate_backend(1)",
            "SELECT \"PG_Sleep\"(1)",
            "SELECT set_config('x', 'y', false)",
            "SELECT nextval('s')",
            "SELECT lo_import('/etc/passwd')",
            "SELECT pg_advisory_lock(1)",
            "SELECT public.my_function(1)",
            "SELECT 1 FROM users WHERE name = my_udf(name)",
            "SELECT * FROM pg_ls_dir('.')",
            "SELECT * FROM dblink('dbname=x', 'select 1') AS t(c int)",
            "SELECT EXISTS (SELECT 1 FROM pg_read_file('/etc/passwd'))",
            "EXPLAIN SELECT pg_promote()",
        ] {
            assert!(
                matches!(
                    validate_sql_statements(sql, &policy),
                    Err(QdxError::ReadOnlyViolation(_))
                ),
                "{sql}"
            );
        }

        // Allow-listed leaves pass unqualified or pg_catalog-qualified, quoted, and nested.
        for sql in [
            "SELECT count(*) FROM users",
            "SELECT lower(name) FROM users",
            "SELECT coalesce(name, '') FROM users",
            "SELECT * FROM generate_series(1, 10)",
            "SELECT pg_catalog.count(*) FROM users",
            "SELECT \"COUNT\"(*) FROM users",
            "SELECT now(), CURRENT_TIMESTAMP, current_date FROM users",
            "SELECT jsonb_build_object('a', count(*)) FROM users GROUP BY id",
            "SELECT row_number() OVER (ORDER BY id) FROM users",
            "WITH c AS (SELECT max(id) AS m FROM users) SELECT * FROM c",
            "SELECT 1 FROM users WHERE id IN (SELECT unnest(array[1, 2]))",
            "SELECT id, rank() OVER w FROM users WINDOW w AS (ORDER BY id)",
        ] {
            assert!(validate_sql_statements(sql, &policy).is_ok(), "{sql}");
        }

        // The allow-list only governs readonly policies.
        let rw = ExecutionPolicy {
            readonly: false,
            ..policy
        };
        assert!(validate_sql_statements("SELECT pg_sleep(1), my_udf(1)", &rw).is_ok());

        // The table must stay sorted and free of duplicates so additions remain reviewable.
        assert!(
            ALLOWED_READONLY_FUNCTIONS
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
    }

    #[test]
    fn readonly_rejects_every_lock_clause_at_every_depth() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };

        for sql in [
            "SELECT 1 FROM t FOR UPDATE",
            "SELECT 1 FROM t FOR SHARE",
            "SELECT 1 FROM t FOR NO KEY UPDATE",
            "SELECT 1 FROM t FOR KEY SHARE",
            "SELECT 1 FROM t FOR UPDATE OF t NOWAIT",
            "SELECT 1 FROM t FOR SHARE OF t SKIP LOCKED",
            "SELECT EXISTS (SELECT 1 FROM t FOR UPDATE)",
            "SELECT * FROM (SELECT * FROM t FOR UPDATE) x",
            "SELECT (SELECT 1 FROM t FOR UPDATE) AS locked",
            "SELECT 1 FROM t WHERE id IN (SELECT id FROM t2 FOR SHARE)",
            "WITH c AS (SELECT 1 FROM t FOR KEY SHARE) SELECT * FROM c",
            "SELECT 1 UNION SELECT 1 FROM t FOR NO KEY UPDATE",
            "EXPLAIN SELECT 1 FROM t FOR UPDATE",
        ] {
            // `sqlparser` 0.64.0 rejects `FOR NO KEY UPDATE` and `FOR KEY SHARE` as parse errors
            // (`Query`) instead of handing them to the readonly walker; either way they never run
            // under a readonly policy. `FOR UPDATE`/`FOR SHARE` parse and must hit the walker.
            let res = validate_sql_statements(sql, &policy);
            let unparsed_lock_variant = (sql.contains("FOR NO KEY UPDATE")
                || sql.contains("FOR KEY SHARE"))
                && matches!(res, Err(QdxError::Query(_)));
            assert!(
                unparsed_lock_variant || matches!(res, Err(QdxError::ReadOnlyViolation(_))),
                "{sql}: {res:?}"
            );
        }

        // Read-write profiles keep row locks, and classification flags every lock variant.
        let rw = ExecutionPolicy {
            readonly: false,
            ..policy
        };
        assert!(validate_sql_statements("SELECT 1 FROM t FOR SHARE", &rw).is_ok());
        let share = classify_query(
            DriverKind::Postgres,
            "SELECT 1 FROM t FOR SHARE",
            EnvironmentTag::Local,
        );
        assert_eq!(share.risk, QueryRiskLevel::Mutating);
    }

    #[test]
    fn browse_filter_and_order_by_reject_sql_comments() {
        let target = "\"public\".\"users\"";

        // A trailing comment would neutralise the appended LIMIT.
        for filter in [
            "status = 1 --",
            "status = 1 /*",
            "status = 1 /* LIMIT 1 */",
            "status = 1 */",
            "-- status = 1",
            "status = 1; --",
        ] {
            assert!(build_sql_browse_query(target, Some(filter), None, 50, 0).is_err(), "{filter}");
            assert!(validate_sql_where_clause(filter).is_err(), "{filter}");
        }
        for order_by in ["id --", "id /*", "id DESC /* x */", "id; --"] {
            assert!(
                build_sql_browse_query(target, None, Some(order_by), 50, 0).is_err(),
                "{order_by}"
            );
            assert!(
                build_sql_browse_query(target, Some("status = 1"), Some(order_by), 50, 0).is_err(),
                "{order_by}"
            );
        }
        assert!(matches!(
            build_sql_browse_query(target, Some("status = 1 --"), None, 50, 0),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("comments")
        ));

        // Comment markers inside string literals are data, not comments.
        let q = build_sql_browse_query(
            target,
            Some("note = '-- not a comment'"),
            Some("id"),
            50,
            0,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"users\" WHERE note = '-- not a comment' ORDER BY id LIMIT 51 OFFSET 0"
        );
        assert!(validate_sql_where_clause("note = '/* x */'").is_ok());
        assert!(validate_sql_where_clause("note = $$--$$").is_ok());
        assert!(
            build_sql_browse_query(target, Some("note = $tag$/*x*/$tag$"), None, 50, 0).is_ok()
        );
    }

    #[test]
    fn mongo_rejects_change_streams_admin_stages_and_tailable_cursors() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };

        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$changeStream": {}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$currentOp": {}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$listLocalSessions": {}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$changeStream": {}}], "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$facet": {"f": [{"$currentOp": {}}]}}]}"#,
            r#"{"find": "orders", "tailable": true}"#,
            r#"{"find": "orders", "tailable": true, "awaitData": true}"#,
            r#"{"find": "orders", "awaitData": true}"#,
        ] {
            assert!(parse_and_validate_mongo_command(cmd, &policy).is_err(), "{cmd}");
        }

        // Never-ending cursors are refused even where writes are allowed.
        let rw = ExecutionPolicy {
            readonly: false,
            ..policy
        };
        assert!(
            parse_and_validate_mongo_command(
                r#"{"aggregate": "orders", "pipeline": [{"$changeStream": {}}]}"#,
                &rw
            )
            .is_err()
        );
        assert!(parse_and_validate_mongo_command(r#"{"find": "orders", "tailable": true}"#, &rw).is_err());

        // Explicitly disabled options and ordinary pipelines stay usable.
        assert!(
            parse_and_validate_mongo_command(
                r#"{"find": "orders", "tailable": false, "filter": {"status": "paid"}}"#,
                &policy
            )
            .is_ok()
        );
        assert!(
            parse_and_validate_mongo_command(
                r#"{"aggregate": "orders", "pipeline": [{"$match": {"status": "paid"}}, {"$lookup": {"from": "items", "pipeline": [{"$match": {"qty": {"$gt": 0}}}], "as": "items"}}]}"#,
                &policy
            )
            .is_ok()
        );
    }

    #[test]
    fn sql_operator_token_limit_rejects_long_operator_chains_before_parsing() {
        let rw = ExecutionPolicy {
            readonly: false,
            max_rows: 100,
            timeout_ms: 5000,
        };

        // The cap is inclusive: `SELECT 1+1+...` carries one `+` per repetition.
        let at_cap = format!("SELECT 1{}", "+1".repeat(MAX_SQL_OPERATOR_TOKENS));
        assert!(check_sql_input_limits(&at_cap).is_ok());
        let over_cap = format!("SELECT 1{}", "+1".repeat(MAX_SQL_OPERATOR_TOKENS + 1));
        assert!(matches!(
            check_sql_input_limits(&over_cap),
            Err(QdxError::Query(msg)) if msg.contains("operator limit")
        ));

        // Every entry point refuses it with the pre-parse guard's message, so the parser never
        // sees the chain.
        assert!(matches!(
            validate_sql_statements(&over_cap, &rw),
            Err(QdxError::Query(msg)) if msg.contains("operator limit")
        ));
        let over_cap_filter = format!("1{}", "+1".repeat(MAX_SQL_OPERATOR_TOKENS + 1));
        assert!(matches!(
            validate_sql_where_clause(&over_cap_filter),
            Err(QdxError::Query(msg)) if msg.contains("operator limit")
        ));
        assert!(matches!(
            build_sql_browse_query("\"public\".\"users\"", Some(&over_cap_filter), None, 50, 0),
            Err(QdxError::Query(msg)) if msg.contains("operator limit")
        ));

        // Operators inside strings and comments are data, not code.
        let padding = "+".repeat(MAX_SQL_OPERATOR_TOKENS + 1);
        for sql in [
            format!("SELECT '{padding}'"),
            format!("SELECT \"{padding}\""),
            format!("SELECT $tag${padding}$tag$"),
            format!("SELECT $${padding}$$"),
            format!("SELECT 1 -- {padding}\n"),
            format!("SELECT 1 /* {padding} */"),
        ] {
            assert!(check_sql_input_limits(&sql).is_ok(), "{sql:.40}");
        }

        // Multi-character symbols are one token and keyword operators are whole words.
        assert_eq!(count_sql_operator_tokens("a::int::text || b <> c AND d <= e"), 6);
        assert_eq!(count_sql_operator_tokens("x NOT LIKE y OR z IS NOT NULL"), 5);
        assert_eq!(
            count_sql_operator_tokens("SELECT \"and\", android, is_active, andy FROM t"),
            0
        );
        let keyword_chain =
            |repetitions| format!("SELECT 1 WHERE 1{}", " AND 1".repeat(repetitions));
        assert!(check_sql_input_limits(&keyword_chain(MAX_SQL_OPERATOR_TOKENS)).is_ok());
        assert!(matches!(
            check_sql_input_limits(&keyword_chain(MAX_SQL_OPERATOR_TOKENS + 1)),
            Err(QdxError::Query(msg)) if msg.contains("operator limit")
        ));
    }

    #[test]
    fn sql_operator_limit_counts_every_operator_token() {
        // Bitwise, regex, and JSON symbols count one token per symbol, longest-first.
        assert_eq!(count_sql_operator_tokens("a | b & c # d ~ e ? f @ g ! h ^ i"), 8);
        assert_eq!(count_sql_operator_tokens("a || b | c"), 2);
        assert_eq!(count_sql_operator_tokens("a != b ! c"), 2);

        // Postfix, set, and expression-form operator keywords.
        assert_eq!(count_sql_operator_tokens("SELECT 'a' COLLATE \"C\""), 1);
        assert_eq!(
            count_sql_operator_tokens(
                "SELECT 1 UNION SELECT 2 INTERSECT SELECT 3 EXCEPT SELECT 4"
            ),
            3
        );
        assert_eq!(count_sql_operator_tokens("CASE WHEN a THEN CAST(b AS int) END"), 2);

        // `AT TIME ZONE` is one operator whatever its case or spacing; `at`, `time`, and
        // `zone` on their own are ordinary identifiers.
        assert_eq!(
            count_sql_operator_tokens("now() AT TIME ZONE 'UTC' at\ntime  zone 'UTC'"),
            2
        );
        assert_eq!(
            count_sql_operator_tokens("SELECT at, time, zone FROM t AT TIME"),
            0
        );
        assert_eq!(
            count_sql_operator_tokens("SELECT AT TIMEZONE, AT TIME ZONK FROM t"),
            0
        );

        // Operators inside string literals are data, not code.
        assert_eq!(count_sql_operator_tokens("SELECT '|&~?@!# COLLATE UNION'"), 0);
    }

    #[test]
    fn deep_operator_chains_without_brackets_are_rejected_cleanly() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };

        // One token past the cap: the pre-parse guard refuses every bracket-free chain before
        // the recursive descent parser (or the AST drop) sees it, under either policy.
        for chain in [
            format!("SELECT 1{}", " | 1".repeat(MAX_SQL_OPERATOR_TOKENS + 1)),
            format!(
                "SELECT 'a'{}",
                " COLLATE \"C\"".repeat(MAX_SQL_OPERATOR_TOKENS + 1)
            ),
            format!(
                "SELECT 1{}",
                " UNION SELECT 1".repeat(MAX_SQL_OPERATOR_TOKENS + 1)
            ),
            format!(
                "SELECT now(){}",
                " AT TIME ZONE 'UTC'".repeat(MAX_SQL_OPERATOR_TOKENS + 1)
            ),
        ] {
            assert!(
                matches!(
                    check_sql_input_limits(&chain),
                    Err(QdxError::Query(msg)) if msg.contains("operator limit")
                ),
                "{chain:.32}"
            );
            for policy in [&ro, &rw] {
                assert!(
                    matches!(
                        validate_sql_statements(&chain, policy),
                        Err(QdxError::Query(msg)) if msg.contains("operator limit")
                    ),
                    "{chain:.32}"
                );
            }
        }

        // Within the token cap but twice the walk depth, the parsed chain is refused before
        // anything renders it: the readonly walk reports a readonly violation and the
        // depth-only walk of a read-write policy a query error.
        for chain in [
            format!("SELECT 1{}", " | 1".repeat(MAX_SQL_OPERATOR_TOKENS)),
            format!(
                "SELECT 'a'{}",
                " COLLATE \"C\"".repeat(MAX_SQL_OPERATOR_TOKENS)
            ),
            format!("SELECT 1{}", " UNION SELECT 1".repeat(MAX_SQL_OPERATOR_TOKENS)),
        ] {
            assert!(check_sql_input_limits(&chain).is_ok(), "{chain:.32}");
            assert!(
                matches!(
                    validate_sql_statements(&chain, &ro),
                    Err(QdxError::ReadOnlyViolation(msg))
                        if msg.contains("nesting exceeds the readonly limit")
                ),
                "{chain:.32}"
            );
            assert!(
                matches!(
                    validate_sql_statements(&chain, &rw),
                    Err(QdxError::Query(msg)) if msg.contains("nesting exceeds the limit")
                ),
                "{chain:.32}"
            );
        }
    }

    #[test]
    fn readonly_bounds_set_operation_depth_before_the_function_walk() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let dialect = PostgreSqlDialect {};

        // A modest chain is a plain readonly query.
        let modest = format!("SELECT 1{}", " UNION SELECT 1".repeat(8));
        assert!(validate_sql_statements(&modest, &ro).is_ok());

        // Twice the walk depth, still within the token cap: `ensure_query_readonly` refuses it
        // on its own, so the set-operation recursion is bounded before the function walk runs.
        let deep = format!(
            "SELECT 1{}",
            " UNION SELECT 1".repeat(MAX_READONLY_WALK_DEPTH as usize * 2)
        );
        assert!(check_sql_input_limits(&deep).is_ok());
        let statements = Parser::parse_sql(&dialect, &deep).unwrap();
        let Statement::Query(query) = &statements[0] else {
            unreachable!("a UNION chain parses as a single query");
        };
        assert!(matches!(
            ensure_query_readonly(query),
            Err(QdxError::ReadOnlyViolation(msg))
                if msg.contains("nesting exceeds the readonly limit")
        ));
        assert!(matches!(
            validate_sql_statements(&deep, &ro),
            Err(QdxError::ReadOnlyViolation(msg))
                if msg.contains("nesting exceeds the readonly limit")
        ));
    }

    #[test]
    fn validate_sql_statements_reverifies_the_rendered_statement() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };
        let dialect = PostgreSqlDialect {};

        // Rendering may normalise keywords; the re-parsed AST must still be the validated one.
        assert_eq!(
            validate_sql_statements("select lower('a') as x; SELECT 1", &ro).unwrap(),
            vec!["SELECT lower('a') AS x".to_string(), "SELECT 1".to_string()]
        );
        assert_eq!(
            validate_sql_statements("select 1 from t for share", &rw).unwrap(),
            vec!["SELECT 1 FROM t FOR SHARE".to_string()]
        );

        let stmt = |sql: &str| Parser::parse_sql(&dialect, sql).unwrap().remove(0);
        let select_one = stmt("SELECT 1");
        assert!(ensure_rendered_statement_matches(&select_one, "SELECT 1", true).is_ok());
        assert!(ensure_rendered_statement_matches(&select_one, "SELECT 1", false).is_ok());

        // A rendering that re-parses into another statement, a batch, or nothing at all is
        // refused under both policies: the text that executes is not the text validated.
        for rendered in ["SELECT 2", "SELECT 1; DROP TABLE t", "SELECT", ""] {
            for readonly in [true, false] {
                assert!(
                    matches!(
                        ensure_rendered_statement_matches(&select_one, rendered, readonly),
                        Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("re-verified")
                    ),
                    "{rendered:?} (readonly={readonly})"
                );
            }
        }

        // Under readonly the rendering must also re-validate on its own.
        let locked = stmt("SELECT 1 FROM t FOR UPDATE");
        let rendered = "SELECT 1 FROM t FOR UPDATE";
        assert!(matches!(
            ensure_rendered_statement_matches(&locked, rendered, true),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("row-locking")
        ));
        assert!(ensure_rendered_statement_matches(&locked, rendered, false).is_ok());
    }

    #[test]
    fn readonly_function_allow_list_refuses_schema_qualified_calls() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };

        // Unqualified and pg_catalog-qualified calls name the same builtin to PostgreSQL.
        for sql in [
            "SELECT lower('a')",
            "SELECT pg_catalog.lower('a')",
            "SELECT PG_CATALOG.lower('a')",
            "SELECT \"pg_catalog\".lower('a')",
            "SELECT * FROM pg_catalog.generate_series(1, 2)",
            "SELECT count(*) FROM users",
        ] {
            assert!(validate_sql_statements(sql, &policy).is_ok(), "{sql}");
        }

        // Any other qualifier names a user-defined function, whatever allow-listed leaf it
        // shadows; a three-part name and a case-different quoted schema are refused too.
        for sql in [
            "SELECT public.lower('a')",
            "SELECT evil.count(*)",
            "SELECT public.pg_catalog.count(*)",
            "SELECT \"PG_CATALOG\".count(*)",
            "SELECT * FROM public.generate_series(1, 2)",
        ] {
            assert!(
                matches!(
                    validate_sql_statements(sql, &policy),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("schema-qualified")
                ),
                "{sql}"
            );
            let classified = classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
        }

        // The rule only governs readonly policies.
        let rw = ExecutionPolicy {
            readonly: false,
            ..policy
        };
        assert!(validate_sql_statements("SELECT public.lower('a')", &rw).is_ok());
    }

    #[test]
    fn readwrite_policy_bounds_query_depth_before_rendering() {
        let rw = ExecutionPolicy {
            readonly: false,
            max_rows: 100,
            timeout_ms: 5000,
        };

        // A flat `UNION` chain opens no bracket and, this short, stays within the operator
        // token cap, so only the AST walk sees its depth. It must be refused before
        // `to_string()` recurses over it.
        let chain = format!(
            "SELECT 1{}",
            " UNION SELECT 1".repeat(MAX_READONLY_WALK_DEPTH as usize + 1)
        );
        assert!(check_sql_input_limits(&chain).is_ok());
        for sql in [&chain, &format!("EXPLAIN {chain}")] {
            assert!(
                matches!(
                    validate_sql_statements(sql, &rw),
                    Err(QdxError::Query(msg)) if msg.contains("nesting exceeds the limit")
                ),
                "{sql:.40}"
            );
        }

        // The readonly rules stay off for read-write policies, and a depth-only walk does not
        // leak that into the readonly walk that follows.
        assert!(validate_sql_statements("SELECT pg_sleep(1) FROM t FOR SHARE", &rw).is_ok());
        let ro = ExecutionPolicy {
            readonly: true,
            ..rw
        };
        assert!(matches!(
            validate_sql_statements("SELECT pg_sleep(1)", &ro),
            Err(QdxError::ReadOnlyViolation(_))
        ));
    }

    #[test]
    fn classify_query_never_marks_select_with_non_allowlisted_function_as_safe_read() {
        for sql in [
            "SELECT pg_sleep(1)",
            "SELECT pg_catalog.pg_terminate_backend(1)",
            "SELECT \"PG_Sleep\"(1)",
            "SELECT * FROM dblink('dbname=x', 'select 1') AS t(c int)",
            "SELECT 1 FROM users WHERE name = my_udf(name)",
            "SELECT * FROM (SELECT http_get('http://169.254.169.254/')) AS t",
            "EXPLAIN SELECT pg_promote()",
        ] {
            let classified = classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|hazard| hazard.code == "unverified_read"),
                "{sql}"
            );
        }

        // Allow-listed functions keep a SELECT a safe read.
        for sql in [
            "SELECT count(*) FROM users",
            "SELECT lower(name) FROM users",
            "SELECT now(), CURRENT_TIMESTAMP",
        ] {
            let classified = classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::SafeRead, "{sql}");
        }
    }

    #[test]
    fn classify_query_never_marks_unparsable_sql_as_safe_read() {
        for sql in ["SELEC 1", "SELECT 1 +", "SELECT * FROM", ";", "this is not sql"] {
            let classified = classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|hazard| hazard.code == "unparsable_sql"),
                "{sql}"
            );
        }

        // Keyword evidence of a drop or a write still raises the risk of unparsable text.
        assert_eq!(
            classify_query(DriverKind::Postgres, "DROP TABLE users (", EnvironmentTag::Local).risk,
            QueryRiskLevel::Destructive
        );
        assert_eq!(
            classify_query(DriverKind::Postgres, "INSERT INTO users (", EnvironmentTag::Local).risk,
            QueryRiskLevel::Mutating
        );
    }

    #[test]
    fn backslash_quote_differentials_are_refused_on_input_and_rendering() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };
        let target = "\"public\".\"users\"";

        // `SELECT 'a\' OR pg_sleep(1) --'`: read with backslash escapes it is one literal, so the
        // call never reaches the allow-list; PostgreSQL (`standard_conforming_strings = on`) ends
        // the literal at `\'` and evaluates `pg_sleep(1)`. The escape reading emits no code after
        // `SELECT `, the standard reading emits the call, and the guard refuses the text.
        let injected = "SELECT 'a\\' OR pg_sleep(1) --'";
        assert_eq!(
            sql_code_bytes(injected, true, DollarTagReading::Postgres),
            b"SELECT "
        );
        assert_eq!(
            sql_code_bytes(injected, false, DollarTagReading::Postgres),
            b"SELECT  OR pg_sleep(1) "
        );
        assert!(matches!(
            ensure_no_backslash_quote_differential(injected),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
        ));
        for policy in [&ro, &rw] {
            assert!(
                matches!(
                    validate_sql_statements(injected, policy),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
                ),
                "readonly = {}",
                policy.readonly
            );
        }

        // The comment-free shape is what reaches the browse bar and `count_rows`.
        let injected = "name = 'a\\' OR pg_sleep(1) OR name = ''";
        assert!(matches!(
            validate_sql_where_clause(injected),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
        ));
        for (filter, order_by) in [
            (Some(injected), None),
            (Some("WHERE id = 1"), Some(injected)),
            (Some(injected), Some("id")),
        ] {
            assert!(
                matches!(
                    build_sql_browse_query(target, filter, order_by, 50, 0),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
                ),
                "filter = {filter:?}, order_by = {order_by:?}"
            );
        }

        // Classification parses arbitrary text; a differential is never labelled a safe read.
        let classified = classify_query(DriverKind::Postgres, injected, EnvironmentTag::Local);
        assert_eq!(classified.risk, QueryRiskLevel::Mutating);
        assert!(
            classified
                .hazards
                .iter()
                .any(|hazard| hazard.code == "unparsable_sql")
        );
        assert_eq!(
            classify_query(
                DriverKind::Postgres,
                "SELECT 'a\\'; DROP TABLE users; --'",
                EnvironmentTag::Local
            )
            .risk,
            QueryRiskLevel::Destructive
        );

        // A trailing backslash on its own is only the first half of the trick. Both readings emit
        // the same code bytes (the escape reading merely leaves the literal unterminated, and
        // its two-byte skip running past the end of the text must not panic), so the guard stays
        // out of the way.
        for sql in ["SELECT '\\'", "SELECT '\\\\'", "SELECT 'C:\\\\Users'"] {
            assert_eq!(
                sql_code_bytes(sql, true, DollarTagReading::Postgres),
                sql_code_bytes(sql, false, DollarTagReading::Postgres),
                "{sql:?}"
            );
            assert!(ensure_no_backslash_quote_differential(sql).is_ok(), "{sql:?}");
        }
        // For `SELECT '\'` the outcome is therefore the parser's alone: it either accepts the
        // literal or reports it unterminated, never a readonly verdict.
        for policy in [&ro, &rw] {
            assert!(
                matches!(
                    validate_sql_statements("SELECT '\\'", policy),
                    Ok(_) | Err(QdxError::Query(_))
                ),
                "readonly = {}",
                policy.readonly
            );
        }

        // Followed by anything, the same trailing backslash hides code from the escape reading.
        for sql in [
            "SELECT '\\' OR pg_sleep(1) --'",
            "SELECT * FROM users WHERE path = '\\' OR 1 = 1 --'",
            "SELECT 1 WHERE name = '\\' OR pg_sleep(1) OR name = ''",
            // Quoted identifiers are read the same two ways.
            "SELECT \"a\\\"b\" FROM t",
        ] {
            assert!(
                matches!(
                    ensure_no_backslash_quote_differential(sql),
                    Err(QdxError::ReadOnlyViolation(_))
                ),
                "{sql:?}"
            );
            for policy in [&ro, &rw] {
                assert!(
                    matches!(
                        validate_sql_statements(sql, policy),
                        Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
                    ),
                    "{sql:?}, readonly = {}",
                    policy.readonly
                );
            }
        }
        assert!(matches!(
            validate_sql_where_clause("path = '\\' OR 1 = 1 --'"),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
        ));

        // `E'a\'b'` is an explicit escape string: PostgreSQL resolves the backslash escape in it
        // whatever `standard_conforming_strings` is set to, so the server is never in doubt. The
        // scanner does not model the `E` prefix, though, and its two readings disagree: under
        // the escape reading the literal is consumed whole, under the standard reading it ends at
        // the backslash. The guard does not bet on which reading the parser applies, so the text
        // is refused under both.
        let escaped = "SELECT E'a\\'b'";
        assert_eq!(
            sql_code_bytes(escaped, true, DollarTagReading::Postgres),
            b"SELECT E"
        );
        assert_eq!(
            sql_code_bytes(escaped, false, DollarTagReading::Postgres),
            b"SELECT Eb"
        );
        assert!(matches!(
            ensure_no_backslash_quote_differential(escaped),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        for policy in [&ro, &rw] {
            assert!(
                matches!(
                    validate_sql_statements(escaped, policy),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
                ),
                "readonly = {}",
                policy.readonly
            );
        }
        // Without a backslash-quote sequence an escape string is not a differential, and neither
        // are a doubled quote, a backslash before an ordinary character, or a dollar-quoted
        // string (which PostgreSQL never reads for escapes).
        for sql in [
            "SELECT E'a''b'",
            "SELECT E'a\\nb'",
            "SELECT E'it''s', E'C:\\\\temp'",
            "SELECT 'it''s', 'a\\nb'",
            "SELECT $tag$a\\'b$tag$, $$\\'$$",
        ] {
            assert!(ensure_no_backslash_quote_differential(sql).is_ok(), "{sql:?}");
        }
    }

    #[test]
    fn build_sql_browse_query_returns_the_reverified_rendering() {
        let target = "\"public\".\"users\"";

        // The validated rendering comes back, not the caller's text: spacing, keyword case, and
        // every other detail are the parser's canonical form of the statement that was checked.
        let q = build_sql_browse_query(target, Some("id>5 order  by id desc"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"users\" WHERE id > 5 ORDER BY id DESC LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        let q = build_sql_browse_query(target, Some("select id from users where id>5;"), None, 50, 0)
            .unwrap();
        assert_eq!(q.sql, "SELECT id FROM users WHERE id > 5 LIMIT 51 OFFSET 0");

        // An appended clause is caller text, so the assembled statement is validated again and
        // its rendering replaces it: the returned string is exactly what was last verified.
        let q = build_sql_browse_query(
            target,
            Some("status='active'"),
            Some("created_at  desc"),
            50,
            10,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"users\" WHERE status = 'active' ORDER BY created_at DESC LIMIT 51 OFFSET 10"
        );
        let q = build_sql_browse_query(target, None, Some("id  desc"), 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"users\" ORDER BY id DESC LIMIT 51 OFFSET 0"
        );

        // A user-supplied LIMIT is kept and nothing is appended after it.
        let q = build_sql_browse_query(target, Some("id>5 limit 3"), None, 50, 0).unwrap();
        assert_eq!(q.sql, "SELECT * FROM \"public\".\"users\" WHERE id > 5 LIMIT 3");
        assert!(q.has_user_limit);
    }

    #[test]
    fn sql_operator_limit_counts_rlike_regexp_xor_div_mod() {
        // Each keyword is one token, matched as a whole word in any case.
        assert_eq!(
            count_sql_operator_tokens("a RLIKE b REGEXP c XOR d DIV e MOD f"),
            5
        );
        assert_eq!(
            count_sql_operator_tokens("a rlike B Regexp c XoR d div E mOd f"),
            5
        );
        assert_eq!(count_sql_operator_tokens("SELECT 'a' NOT RLIKE 'b'"), 2);

        // Longer identifiers that merely begin with a keyword, and quoted names, are not
        // operators; inside string literals the words are data.
        assert_eq!(
            count_sql_operator_tokens("SELECT rlikes, regexp_like, xoring, dividends, modulo FROM t"),
            0
        );
        assert_eq!(count_sql_operator_tokens("SELECT \"xor\", \"div\" FROM t"), 0);
        assert_eq!(count_sql_operator_tokens("SELECT 'RLIKE REGEXP XOR DIV MOD'"), 0);
    }

    #[test]
    fn deep_rlike_regexp_xor_chains_are_rejected_before_ast_construction() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };
        let target = "\"public\".\"users\"";

        // PostgreSQL has no `RLIKE` / `REGEXP` / `XOR` / `DIV` / `MOD` operators, but the parser
        // accepts them as binary operators and nests one level per link, exactly like `AND` or
        // `|`, so a flat chain must be bounded before the recursive descent parser sees it.
        for link in [" RLIKE 'b'", " REGEXP 'b'", " XOR false", " DIV 1", " MOD 1"] {
            // The cap is inclusive.
            let at_cap = format!("SELECT true{}", link.repeat(MAX_SQL_OPERATOR_TOKENS));
            assert!(check_sql_input_limits(&at_cap).is_ok(), "{link}");

            // One link more is refused with the pre-parse guard's own message, which only
            // `check_sql_input_limits` produces and which runs ahead of every parse: no AST is
            // ever built from the chain, under either policy.
            let over_cap = format!("SELECT true{}", link.repeat(MAX_SQL_OPERATOR_TOKENS + 1));
            assert!(
                matches!(
                    check_sql_input_limits(&over_cap),
                    Err(QdxError::Query(msg)) if msg.contains("operator limit")
                ),
                "{link}"
            );
            for policy in [&ro, &rw] {
                assert!(
                    matches!(
                        validate_sql_statements(&over_cap, policy),
                        Err(QdxError::Query(msg)) if msg.contains("operator limit")
                    ),
                    "{link}, readonly = {}",
                    policy.readonly
                );
            }

            // The clause entry points refuse it the same way, before any statement is assembled.
            let filter = format!("true{}", link.repeat(MAX_SQL_OPERATOR_TOKENS + 1));
            assert!(
                matches!(
                    validate_sql_where_clause(&filter),
                    Err(QdxError::Query(msg)) if msg.contains("operator limit")
                ),
                "{link}"
            );
            assert!(
                matches!(
                    build_sql_browse_query(target, Some(&filter), None, 50, 0),
                    Err(QdxError::Query(msg)) if msg.contains("operator limit")
                ),
                "{link}"
            );
        }
    }

    #[test]
    fn mongo_rejects_cross_database_out_and_merge_under_every_policy() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };

        // A `$out` / `$merge` that names a database writes outside the one the policy governs,
        // so it is refused whether or not writes are allowed, at the top level and at any depth.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$out": {"db": "other", "coll": "x"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$out": {"coll": "x", "db": "other"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$merge": {"into": {"db": "other", "coll": "x"}}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$merge": {"into": {"db": "other", "coll": "x"}, "on": "_id", "whenMatched": "merge", "whenNotMatched": "insert"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$match": {"status": "paid"}}, {"$merge": {"into": {"db": "other", "coll": "x"}}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$out": {"db": "other", "coll": "x"}}], "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"coll": "items", "pipeline": [{"$merge": {"into": {"db": "other", "coll": "x"}}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$facet": {"copied": [{"$merge": {"into": {"db": "other", "coll": "x"}}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$unionWith": {"coll": "more", "pipeline": [{"$facet": {"f": [{"$out": {"db": "other", "coll": "x"}}]}}]}}], "as": "items"}}]}"#,
        ] {
            for policy in [&ro, &rw] {
                let res = parse_and_validate_mongo_command(cmd, policy);
                assert!(
                    matches!(&res, Err(QdxError::Query(msg)) if msg.contains("another database")),
                    "{cmd} (readonly = {}): {res:?}",
                    policy.readonly
                );
            }
        }

        // Without a database the target is the connection's own, so only the policy decides:
        // readonly refuses every `$out` / `$merge`, a write policy allows them.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$out": "local_coll"}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$out": {"coll": "local_coll"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$merge": {"into": "local_coll"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$merge": {"into": {"coll": "local_coll"}, "whenMatched": "replace"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$merge": {"into": "local_coll"}}], "as": "items"}}]}"#,
        ] {
            assert!(
                matches!(
                    parse_and_validate_mongo_command(cmd, &ro),
                    Err(QdxError::ReadOnlyViolation(_))
                ),
                "{cmd}"
            );
            assert!(
                parse_and_validate_mongo_command(cmd, &rw).is_ok(),
                "{cmd}"
            );
        }

        // A field merely named `db` is data, not a write target.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$match": {"db": "other"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$addFields": {"db": "other"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$match": {"db": "other"}}], "as": "items"}}]}"#,
        ] {
            assert!(
                parse_and_validate_mongo_command(cmd, &ro).is_ok(),
                "{cmd}"
            );
        }
    }

    #[test]
    fn mongo_rejects_cross_database_lookup_unionwith_and_graphlookup_under_every_policy() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };

        // A `$lookup` / `$unionWith` / `$graphLookup` whose target names a database reaches
        // outside the database the policy governs, so it is refused whether or not writes are
        // allowed: at the top level, inside a `$lookup` / `$unionWith` sub-pipeline, and
        // inside a `$facet`.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": {"db": "other", "coll": "items"}, "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"db": "other", "from": "items", "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"coll": {"db": "other", "coll": "items"}}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"db": "other", "coll": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$graphLookup": {"from": {"db": "other", "coll": "items"}, "startWith": "$_id", "connectFromField": "_id", "connectToField": "parent", "as": "chain"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"coll": "items", "pipeline": [{"$lookup": {"from": {"db": "other", "coll": "more"}, "as": "more"}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$unionWith": {"coll": {"db": "other", "coll": "more"}}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$lookup": {"from": "items2", "pipeline": [{"$graphLookup": {"from": {"db": "other", "coll": "more"}, "startWith": "$_id", "connectFromField": "_id", "connectToField": "parent", "as": "chain"}}], "as": "nested"}}], "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$facet": {"linked": [{"$unionWith": {"coll": {"db": "other", "coll": "items"}}}]}}]}"#,
        ] {
            for policy in [&ro, &rw] {
                let res = parse_and_validate_mongo_command(cmd, policy);
                assert!(
                    matches!(&res, Err(QdxError::Query(msg)) if msg.contains("another database")),
                    "{cmd} (readonly = {}): {res:?}",
                    policy.readonly
                );
            }
        }

        // A target in the connection's own database (a bare collection name, or a document
        // without `"db"`) stays allowed under both policies, and a field merely named `db`
        // deeper inside the stage is data, not a target.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "localField": "item_id", "foreignField": "_id", "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "let": {"db": "$db"}, "pipeline": [{"$match": {"db": "$$db"}}], "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": {"coll": "items"}, "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": "items"}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"coll": "items", "pipeline": [{"$addFields": {"db": "other"}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$graphLookup": {"from": "items", "startWith": "$_id", "connectFromField": "_id", "connectToField": "parent", "as": "chain"}}]}"#,
        ] {
            assert!(parse_and_validate_mongo_command(cmd, &ro).is_ok(), "{cmd}");
            assert!(parse_and_validate_mongo_command(cmd, &rw).is_ok(), "{cmd}");
        }
    }

    #[test]
    fn classify_mongo_never_marks_unknown_or_malformed_commands_as_safe_read() {
        // The recognised read commands keep their verb and stay safe reads.
        for (query, verb) in [
            (r#"{"find": "orders", "filter": {"status": "paid"}, "limit": 20}"#, "find"),
            (
                r#"{"aggregate": "orders", "pipeline": [{"$match": {"status": "paid"}}]}"#,
                "aggregate",
            ),
            (r#"{"count": "orders", "filter": {"status": "paid"}}"#, "count"),
            (r#"{"distinct": "orders", "field": "status"}"#, "distinct"),
        ] {
            let classified = classify_query(DriverKind::Mongo, query, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::SafeRead, "{query}");
            assert_eq!(classified.verb, verb, "{query}");
            assert!(classified.hazards.is_empty(), "{query}");
        }

        // Text that is not JSON fails closed; keyword evidence of a drop still escalates.
        for query in [
            "db.orders.find({})",
            "db.orders.updateMany({}, {$set: {paid: true}})",
            "this is not a command",
            "{",
        ] {
            let classified = classify_query(DriverKind::Mongo, query, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{query}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|hazard| hazard.code == "unparsable_mongo"),
                "{query}"
            );
        }
        for query in [
            "db.orders.drop()",
            "db.orders.aggregate([{$out: {db: 'other'}}])",
        ] {
            let classified = classify_query(DriverKind::Mongo, query, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Destructive, "{query}");
        }

        // JSON that is not a command object fails closed as well.
        for query in [
            r#""find""#,
            "42",
            "null",
            "true",
            r#"["find"]"#,
            r#"[{"find": "orders"}]"#,
        ] {
            let classified = classify_query(DriverKind::Mongo, query, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{query}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|hazard| hazard.code == "unparsable_mongo"),
                "{query}"
            );
        }

        // A well-formed object running anything but a read command is never a safe read:
        // wire-level writes and admin commands the executor does not model, an empty object,
        // and a read command whose collection is missing or malformed.
        for query in [
            r#"{"insert": "orders", "documents": [{"a": 1}]}"#,
            r#"{"update": "orders", "updates": [{"q": {}, "u": {"$set": {"a": 1}}}]}"#,
            r#"{"delete": "orders", "deletes": [{"q": {}, "limit": 0}]}"#,
            r#"{"findAndModify": "orders", "update": {"$set": {"a": 1}}}"#,
            r#"{"create": "orders"}"#,
            r#"{"killCursors": "orders", "cursors": [0]}"#,
            r#"{}"#,
            r#"{"frobnicate": "orders"}"#,
            r#"{"find": 42}"#,
            r#"{"find": "   "}"#,
        ] {
            let classified = classify_query(DriverKind::Mongo, query, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{query}");
            assert_eq!(classified.verb, "mongo", "{query}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|hazard| hazard.code == "mongo_unknown_command"),
                "{query}"
            );
        }

        // A write command outranks an unrecognised key riding along with it, and on a prod
        // profile anything that is not a safe read asks for typed confirmation.
        let mixed = classify_query(
            DriverKind::Mongo,
            r#"{"find": "orders", "insertOne": "orders"}"#,
            EnvironmentTag::Local,
        );
        assert_eq!(mixed.risk, QueryRiskLevel::Mutating);
        assert_eq!(mixed.verb, "insertOne");
        let prod_unknown = classify_query(
            DriverKind::Mongo,
            r#"{"frobnicate": "orders"}"#,
            EnvironmentTag::Prod,
        );
        assert_eq!(prod_unknown.risk, QueryRiskLevel::Mutating);
        assert!(prod_unknown.requires_typed_confirmation);
    }

    #[test]
    fn readonly_blocks_select_into_and_data_modifying_ctes_in_every_nested_query() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };

        // A nested `Query` is a whole query: it can create a table or modify data from inside
        // a derived table, a scalar or `EXISTS` subquery, an `IN (SELECT ...)`, or a CTE, at
        // any depth. Each is refused under readonly and never classified as a safe read.
        for sql in [
            "SELECT * INTO backup_users FROM users",
            "WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted",
            "SELECT * FROM (SELECT * INTO backup_users FROM users) AS b",
            "SELECT * FROM (WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted) AS d",
            "SELECT * FROM users JOIN (SELECT * INTO backup_users FROM users) AS b ON true",
            "SELECT (SELECT * INTO backup_users FROM users) AS b",
            "SELECT EXISTS (SELECT * INTO backup_users FROM users)",
            "SELECT EXISTS (WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted)",
            "SELECT 1 FROM users WHERE id IN (SELECT id INTO backup_ids FROM users)",
            "WITH c AS (SELECT * FROM (SELECT * INTO backup_users FROM users) AS b) SELECT * FROM c",
            "WITH c AS (SELECT EXISTS (WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted)) SELECT * FROM c",
            "SELECT * FROM (SELECT * FROM (WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted) AS d) AS deep_q",
            "EXPLAIN SELECT * FROM (SELECT * INTO backup_users FROM users) AS b",
        ] {
            let res = validate_sql_statements(sql, &ro);
            assert!(
                matches!(res, Err(QdxError::ReadOnlyViolation(_))),
                "{sql}: {res:?}"
            );
            assert_eq!(
                classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::Mutating,
                "{sql}"
            );
        }

        // The nested query is judged on its own: the structural readonly walk refuses it, the
        // full readonly walk refuses it as well, and the depth-only walk of a read-write policy
        // leaves it alone, so a write profile can still run it.
        for sql in [
            "SELECT * FROM (SELECT * INTO backup_users FROM users) AS b",
            "SELECT * FROM (WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted) AS d",
        ] {
            let statements = Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap();
            let Statement::Query(query) = &statements[0] else {
                unreachable!("{sql} parses as a single query");
            };
            assert!(ensure_query_readonly(query).is_err(), "{sql}");
            assert!(ensure_query_functions_safe(query).is_err(), "{sql}");
            assert!(ensure_query_depth_bounded(query).is_ok(), "{sql}");
            assert!(validate_sql_statements(sql, &rw).is_ok(), "{sql}");
        }

        // Plain nested reads stay readonly-safe.
        for sql in [
            "SELECT * FROM (SELECT * FROM users) AS b",
            "SELECT * FROM (WITH c AS (SELECT * FROM users) SELECT * FROM c) AS d",
            "SELECT (SELECT max(id) FROM users) AS top_id",
            "SELECT EXISTS (SELECT 1 FROM users WHERE id = 1)",
            "SELECT 1 FROM users WHERE id IN (SELECT id FROM users)",
            "WITH c AS (SELECT * FROM (SELECT * FROM users) AS b) SELECT * FROM c",
        ] {
            assert!(validate_sql_statements(sql, &ro).is_ok(), "{sql}");
            assert_eq!(
                classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{sql}"
            );
        }
    }

    /// A `SELECT 1` query whose single projection item is `value`.
    fn query_with_literal(value: SqlValue) -> Query {
        let statements = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT 1").unwrap();
        let Some(Statement::Query(mut query)) = statements.into_iter().next() else {
            unreachable!("SELECT 1 parses as a single query");
        };
        let SetExpr::Select(select) = query.body.as_mut() else {
            unreachable!("SELECT 1 has a SELECT body");
        };
        select.projection[0] = SelectItem::UnnamedExpr(Expr::Value(value.with_empty_span()));
        *query
    }

    #[test]
    fn dollar_quote_tag_differentials_are_refused_on_input_and_rendering() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };
        let target = "\"public\".\"users\"";

        // `SELECT $a$b$ $a$ , pg_sleep(1), $a$ $a$b$`: PostgreSQL ends the tag at the first
        // `$`, so the tag is `a`, the first string is `$a$b$ $a$`, and `pg_sleep(1)` is code.
        // A permissive lexer reads the tag `a$b` and takes everything after `SELECT ` as one
        // string literal. Whatever the parser makes of it, the two readings disagree on which
        // bytes are code, so the text is refused before it is parsed.
        let injected = "SELECT $a$b$ $a$ , pg_sleep(1), $a$ $a$b$";
        assert_eq!(
            sql_code_bytes(injected, false, DollarTagReading::Postgres),
            b"SELECT  , pg_sleep(1), b$"
        );
        assert_eq!(
            sql_code_bytes(injected, false, DollarTagReading::Permissive),
            b"SELECT "
        );
        assert!(matches!(
            ensure_no_dollar_quote_tag_differential(injected),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
        ));
        for policy in [&ro, &rw] {
            assert!(
                matches!(
                    validate_sql_statements(injected, policy),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "readonly = {}",
                policy.readonly
            );
        }
        assert!(matches!(
            parse_single_readonly_query(injected),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
        ));

        // The clause entry points refuse it on the raw caller text, before a statement is
        // assembled around it.
        let clause = "note = $a$b$ $a$ OR note = $a$ $a$b$";
        assert!(matches!(
            validate_sql_where_clause(clause),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
        ));
        for (filter, order_by) in [
            (Some(clause), None),
            (None, Some(clause)),
            (Some("id = 1"), Some(clause)),
        ] {
            assert!(
                matches!(
                    build_sql_browse_query(target, filter, order_by, 50, 0),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "filter = {filter:?}, order_by = {order_by:?}"
            );
        }

        // Classification parses arbitrary text; it is never labelled a safe read.
        let classified = classify_query(DriverKind::Postgres, injected, EnvironmentTag::Local);
        assert_eq!(classified.risk, QueryRiskLevel::Mutating);
        assert!(
            classified
                .hazards
                .iter()
                .any(|hazard| hazard.code == "unparsable_sql")
        );

        // Rendered SQL is held to the same rule, under both policies.
        let select_one = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT 1")
            .unwrap()
            .remove(0);
        for readonly in [true, false] {
            assert!(
                matches!(
                    ensure_rendered_statement_matches(&select_one, injected, readonly),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "readonly = {readonly}"
            );
        }

        // Valid PostgreSQL dollar-quoted strings pass: `$$` is read the same way by both
        // lexers (a tag never starts with `$`), and so is a tagged string whose content does
        // not open with tag bytes followed by `$`.
        for sql in [
            "SELECT $$hello$$",
            "SELECT $tag$hello$tag$",
            "SELECT $tag$ $b$ $tag$, $$, 1$$",
            "SELECT $tag$/*x*/$tag$::text",
            "SELECT $tag$$1$tag$",
        ] {
            assert!(ensure_no_dollar_quote_tag_differential(sql).is_ok(), "{sql}");
            for policy in [&ro, &rw] {
                assert!(
                    validate_sql_statements(sql, policy).is_ok(),
                    "{sql}, readonly = {}",
                    policy.readonly
                );
            }
        }
        for sql in [
            "SELECT a$b$c FROM t WHERE id = $1",
            "SELECT $tag$a\\'b$tag$",
            "note = $$--$$",
        ] {
            assert!(ensure_no_dollar_quote_tag_differential(sql).is_ok(), "{sql}");
        }
        assert_eq!(
            validate_sql_statements("SELECT $tag$hello$tag$", &ro).unwrap(),
            vec!["SELECT $tag$hello$tag$".to_string()]
        );
        for sql in ["SELECT $$hello$$", "SELECT $tag$hello$tag$"] {
            assert_eq!(
                classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{sql}"
            );
        }
        assert!(
            build_sql_browse_query(target, Some("note = $tag$/*x*/$tag$"), None, 50, 0).is_ok()
        );

        // A tagged string whose content opens with tag bytes and then a `$` is ambiguous even
        // when PostgreSQL alone would read it as intended: as soon as anything follows the
        // string, the readings disagree on where it ends, so it is refused rather than betting
        // on the parser. Leading the content with any other character, or using `$$`, is
        // unambiguous.
        for sql in [
            "SELECT $tag$hello$tag$, 1",
            "SELECT $tag$$tag$::text",
            "SELECT COALESCE(name, $tag$abc$def$tag$) FROM users",
        ] {
            assert!(
                matches!(
                    validate_sql_statements(sql, &rw),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "{sql}"
            );
        }
        for sql in [
            "SELECT $tag$ hello$tag$, 1",
            "SELECT $$hello$tag$$, 1",
            "SELECT $tag$'hello'$tag$::text",
        ] {
            assert!(validate_sql_statements(sql, &rw).is_ok(), "{sql}");
        }
    }

    #[test]
    fn dollar_quoted_tags_are_judged_again_in_the_parsed_tree() {
        // A tag is valid when empty, or a letter or underscore followed by letters, digits,
        // and underscores; `$` or anything else in it means a more permissive lexer read it.
        for tag in [
            None,
            Some(String::new()),
            Some("_".to_string()),
            Some("a1_B".to_string()),
        ] {
            let literal = SqlValue::DollarQuotedString(DollarQuotedString {
                value: "x".to_string(),
                tag,
            });
            assert!(ensure_dollar_quoted_tags_valid(&literal).is_ok());
        }
        for tag in ["a$b", "$", "$a", "1abc", "a-b", "tag ", "é"] {
            let literal = SqlValue::DollarQuotedString(DollarQuotedString {
                value: "x".to_string(),
                tag: Some(tag.to_string()),
            });
            assert!(
                matches!(
                    ensure_dollar_quoted_tags_valid(&literal),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "{tag:?}"
            );
        }

        // Every walk of a query reaches its literals, so a parsed tag containing `$` is refused
        // under a readonly policy and, with its own message rather than the nesting error,
        // under a read-write one. In practice neither walk sees one: the pre-parse guard
        // refuses the text first.
        let injected = query_with_literal(SqlValue::DollarQuotedString(DollarQuotedString {
            value: " $a$ , pg_sleep(1), $a$ ".to_string(),
            tag: Some("a$b".to_string()),
        }));
        for result in [
            ensure_query_readonly(&injected),
            ensure_query_functions_safe(&injected),
            ensure_query_depth_bounded(&injected),
        ] {
            assert!(
                matches!(
                    &result,
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "{result:?}"
            );
        }

        // Parsed from text, a valid tag passes the same walks.
        let statements = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT $tag$hello$tag$").unwrap();
        let Statement::Query(parsed) = &statements[0] else {
            unreachable!("parses as a single query");
        };
        assert!(ensure_query_readonly(parsed).is_ok());
        assert!(ensure_query_depth_bounded(parsed).is_ok());
    }

    #[test]
    fn mongo_input_limit_rejects_oversized_commands_before_json_parsing() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        assert_eq!(MAX_MONGO_INPUT_BYTES, MAX_SQL_INPUT_BYTES);
        let command = |padding: usize| {
            format!(
                r#"{{"find": "orders", "filter": {{"pad": "{}"}}}}"#,
                "x".repeat(padding)
            )
        };
        let fixed = command(0).len();

        // The cap is inclusive: a command exactly at it is parsed and validated as usual.
        let at_cap = command(MAX_MONGO_INPUT_BYTES - fixed);
        assert_eq!(at_cap.len(), MAX_MONGO_INPUT_BYTES);
        assert!(parse_and_validate_mongo_command(&at_cap, &policy).is_ok());

        // One byte past it is refused with the size message, whether or not it is valid JSON:
        // the check runs before the JSON parser, which would otherwise report a syntax error.
        let over_cap = command(MAX_MONGO_INPUT_BYTES - fixed + 1);
        assert_eq!(over_cap.len(), MAX_MONGO_INPUT_BYTES + 1);
        assert!(matches!(
            parse_and_validate_mongo_command(&over_cap, &policy),
            Err(QdxError::Query(msg)) if msg.contains("input limit")
        ));
        let not_json = "x".repeat(MAX_MONGO_INPUT_BYTES + 1);
        assert!(matches!(
            parse_and_validate_mongo_command(&not_json, &policy),
            Err(QdxError::Query(msg)) if msg.contains("input limit")
        ));

        // Surrounding whitespace is trimmed first, so only the command itself counts.
        let padded = format!(" \n{at_cap}\n ");
        assert!(parse_and_validate_mongo_command(&padded, &policy).is_ok());
    }

    #[test]
    fn mongo_blocks_bulk_write_stage_in_readonly_and_cross_db_writes() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            max_rows: 100,
            timeout_ms: 5000,
        };

        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$bulkWrite": {"ops": []}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$bulkWrite": {"ops": []}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"coll": "items", "pipeline": [{"$bulkWrite": {"ops": []}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$facet": {"a": [{"$bulkWrite": {"ops": []}}]}}]}"#,
        ] {
            let err = parse_and_validate_mongo_command(cmd, &ro).unwrap_err();
            assert!(
                matches!(err, QdxError::ReadOnlyViolation(ref msg) if msg.contains("$bulkWrite")),
                "expected ReadOnlyViolation for {cmd}, got {err:?}"
            );
            let classified = classify_query(DriverKind::Mongo, cmd, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Destructive, "{cmd}");
        }

        // Non-JSON mentioning `$bulkWrite` fails closed as Destructive.
        assert_eq!(
            classify_query(
                DriverKind::Mongo,
                "db.orders.aggregate([{$bulkWrite: {}}])",
                EnvironmentTag::Local
            )
            .risk,
            QueryRiskLevel::Destructive
        );

        // Cross-database `$bulkWrite` (`db`, `ns`, `nsInfo`) is refused under both policies.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$bulkWrite": {"db": "other", "ops": []}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$bulkWrite": {"ns": "other.users", "ops": []}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$bulkWrite": {"nsInfo": [{"ns": "other.users"}], "ops": []}}]}"#,
        ] {
            for policy in [&ro, &rw] {
                let err = parse_and_validate_mongo_command(cmd, policy).unwrap_err();
                assert!(
                    matches!(err, QdxError::Query(ref msg) if msg.contains("$bulkWrite")),
                    "expected Query error for {cmd} (readonly={}), got {err:?}",
                    policy.readonly
                );
            }
        }
    }

    fn redis_policy(readonly: bool) -> ExecutionPolicy {
        ExecutionPolicy {
            readonly,
            max_rows: 100,
            timeout_ms: 5_000,
        }
    }

    #[test]
    fn redis_parser_splits_arguments_like_redis_cli() {
        let commands = parse_and_validate_redis_commands(
            "# a comment\n\n   // another comment\r\nPING\r\n  INFO    server  \nSET \"k 1\" \
             'a b' \"c\\\"d\" e\"f\"'g'\nGET \"tab\\there\\nnew\\x41\\x7f\" ''",
            &redis_policy(false),
        )
        .unwrap();
        assert_eq!(commands[0], ["PING"].map(String::from));
        assert_eq!(commands[1], ["INFO", "server"].map(String::from));
        assert_eq!(
            commands[2],
            ["SET", "k 1", "a b", "c\"d", "efg"].map(String::from)
        );
        // Backslash escapes live inside double quotes only: `\n` is a newline there ...
        assert_eq!(
            commands[3],
            ["GET", "tab\there\nnewA\u{7f}", ""].map(String::from)
        );
        // ... a bare backslash is literal, a `#` in the middle of a line is an argument, and
        // only ASCII whitespace separates arguments.
        let commands = parse_and_validate_redis_commands(
            "GET a\\nb # not-a-comment x\u{a0}y",
            &redis_policy(true),
        )
        .unwrap();
        assert_eq!(
            commands[0],
            ["GET", "a\\nb", "#", "not-a-comment", "x\u{a0}y"].map(String::from)
        );
    }

    #[test]
    fn redis_readonly_runs_only_the_listed_reads() {
        for query in [
            "PING\nINFO server",
            "get cache:user:1",
            "SCAN 0 MATCH user:* COUNT 100",
            "HGETALL h",
            "ZRANGE z 0 -1 WITHSCORES",
            "XINFO STREAM s",
            "JSON.GET doc $.a",
            // The subcommands of `OBJECT` and `MEMORY` that only read.
            "OBJECT ENCODING k",
            "object refcount k",
            "MEMORY USAGE k",
            "MEMORY STATS",
        ] {
            parse_and_validate_redis_commands(query, &redis_policy(true))
                .unwrap_or_else(|err| panic!("{query}: {err}"));
            assert_eq!(
                classify_query(DriverKind::Redis, query, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{query}"
            );
        }

        // `KEYS` and `SELECT` are refused with a message that says what to do instead; every
        // other command, known or not, is refused too.
        for (query, hint) in [
            ("KEYS *", "use SCAN"),
            ("keys user:*", "use SCAN"),
            ("select 2", "another database"),
            ("SET k v", "refused in readonly"),
            ("DEL k", "refused in readonly"),
            ("EVAL \"return 1\" 0", "refused in readonly"),
            ("FLUSHALL", "refused in readonly"),
            ("CONFIG GET maxmemory", "refused in readonly"),
            ("ACL WHOAMI", "refused in readonly"),
            ("OBJECT HELP", "refused in readonly"),
            ("MEMORY PURGE", "refused in readonly"),
            ("SORT mylist", "refused in readonly"),
            ("SOMENEWCMD k", "refused in readonly"),
            ("AUTH somebody pw", "refused in readonly"),
            // A read cannot smuggle a write in behind it.
            ("GET k\nDEL k", "'DEL'"),
        ] {
            let err = parse_and_validate_redis_commands(query, &redis_policy(true))
                .err()
                .unwrap_or_else(|| panic!("{query} must be refused"));
            assert!(
                matches!(err, QdxError::ReadOnlyViolation(_)),
                "{query}: {err}"
            );
            assert!(err.to_string().contains(hint), "{query}: {err}");
        }

        // All of it runs again once writes are allowed; the policy only ever refuses reads.
        for query in [
            "KEYS *",
            "SET k v",
            "FLUSHALL",
            "SELECT 2",
            "CONFIG GET maxmemory",
            "SOMENEWCMD k",
        ] {
            assert_eq!(
                parse_and_validate_redis_commands(query, &redis_policy(false))
                    .unwrap()
                    .len(),
                1,
                "{query}"
            );
        }
    }

    #[test]
    fn redis_readonly_bounds_batch_size_and_input_bytes() {
        let at_cap = "PING\n".repeat(MAX_READONLY_STATEMENTS);
        assert_eq!(
            parse_and_validate_redis_commands(&at_cap, &redis_policy(true))
                .unwrap()
                .len(),
            MAX_READONLY_STATEMENTS
        );
        let over_cap = format!("{at_cap}PING");
        let err = parse_and_validate_redis_commands(&over_cap, &redis_policy(true)).unwrap_err();
        assert!(
            matches!(&err, QdxError::ReadOnlyViolation(msg) if msg.contains("at most 10 commands")),
            "{err}"
        );
        // Comments and blank lines are not commands, and write mode has no count limit (the
        // executor bounds the time and memory of a batch instead).
        assert_eq!(
            parse_and_validate_redis_commands("# c\n\n// d\r\nPING", &redis_policy(true))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            parse_and_validate_redis_commands(&"PING\n".repeat(50), &redis_policy(false))
                .unwrap()
                .len(),
            50
        );

        // Oversized text is refused before it is parsed, whatever the policy.
        assert_eq!(MAX_REDIS_INPUT_BYTES, MAX_SQL_INPUT_BYTES);
        let oversized = format!("SET k {}", "x".repeat(MAX_REDIS_INPUT_BYTES));
        let err = parse_and_validate_redis_commands(&oversized, &redis_policy(true)).unwrap_err();
        assert!(
            matches!(&err, QdxError::Query(msg) if msg.contains("input limit")),
            "{err}"
        );

        for empty in ["", "   \n\r\n", "# only a comment\n// and this"] {
            let err = parse_and_validate_redis_commands(empty, &redis_policy(false)).unwrap_err();
            assert!(matches!(err, QdxError::Query(_)), "{empty:?}: {err}");
        }
    }

    #[test]
    fn redis_parser_fails_closed_on_unterminated_quotes_and_bad_escapes() {
        for bad in [
            "GET \"unterminated",
            "GET 'unterminated",
            // The escaped quote does not close the argument.
            "GET \"trailing\\\"",
            "GET \"dangling\\",
            "GET \"\\xZZ\"",
            "GET \"\\x4\"",
            // Byte escapes cover ASCII only; other text is written as UTF-8.
            "GET \"\\x80\"",
            "GET \"\\xff\"",
        ] {
            let err = parse_and_validate_redis_commands(bad, &redis_policy(false)).unwrap_err();
            assert!(matches!(err, QdxError::Query(_)), "{bad}: {err}");
            // It is never a safe read either.
            let classified = classify_query(DriverKind::Redis, bad, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{bad}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|h| h.code == "unparsable_redis"),
                "{bad}"
            );
        }
    }

    #[test]
    fn classify_redis_ranks_commands_and_flags_hazards() {
        let local = EnvironmentTag::Local;
        let read = classify_query(DriverKind::Redis, "PING\nGET k", local);
        assert_eq!(read.risk, QueryRiskLevel::SafeRead);
        assert_eq!(read.verb, "GET");
        assert!(read.hazards.is_empty());
        assert!(!read.requires_typed_confirmation);

        // `KEYS` is a read that endangers the server: flagged, and never safe.
        let keys = classify_query(DriverKind::Redis, "keys *", local);
        assert_eq!(keys.risk, QueryRiskLevel::Mutating);
        assert_eq!(keys.verb, "KEYS");
        assert!(!keys.requires_typed_confirmation);
        assert!(
            keys.hazards
                .iter()
                .any(|h| h.code == "redis_blocking_scan" && h.message.contains("SCAN"))
        );

        // Server-wide, administrative and code-executing commands need a typed confirmation.
        for (query, verb) in [
            ("FLUSHALL", "FLUSHALL"),
            ("flushdb async", "FLUSHDB"),
            ("SHUTDOWN NOSAVE", "SHUTDOWN"),
            ("DEBUG SLEEP 5", "DEBUG"),
            ("CONFIG SET maxmemory 100mb", "CONFIG"),
            ("CONFIG REWRITE", "CONFIG"),
            ("acl setuser qdx on >pw", "ACL"),
            ("SCRIPT LOAD \"return 1\"", "SCRIPT"),
            (
                "FUNCTION LOAD \"redis.register_function('f', function() end)\"",
                "FUNCTION",
            ),
            ("EVALSHA_RO abc 0", "EVALSHA_RO"),
            ("FCALL f 0", "FCALL"),
            ("SWAPDB 0 1", "SWAPDB"),
            ("MIGRATE h 6379 k 0 1000", "MIGRATE"),
            ("REPLICAOF h 6379", "REPLICAOF"),
            ("FAILOVER ABORT", "FAILOVER"),
        ] {
            let classified = classify_query(DriverKind::Redis, query, local);
            assert_eq!(classified.risk, QueryRiskLevel::Destructive, "{query}");
            assert_eq!(classified.verb, verb, "{query}");
            assert!(classified.requires_typed_confirmation, "{query}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|h| h.code == "redis_destructive"),
                "{query}"
            );
        }

        // `CONFIG GET` and `ACL GETUSER` expose server settings and credential metadata, so
        // they are classified as destructive and require typed confirmation.
        for (query, code) in [
            ("CONFIG GET maxmemory", "redis_destructive"),
            ("ACL GETUSER default", "redis_destructive"),
        ] {
            let classified = classify_query(DriverKind::Redis, query, local);
            assert_eq!(classified.risk, QueryRiskLevel::Destructive, "{query}");
            assert!(classified.requires_typed_confirmation, "{query}");
            assert!(classified.hazards.iter().any(|h| h.code == code), "{query}");
        }
        // `ACL WHOAMI` only reports the caller's own username: not a safe read, but mutating.
        let whoami = classify_query(DriverKind::Redis, "ACL WHOAMI", local);
        assert_eq!(whoami.risk, QueryRiskLevel::Mutating);
        assert!(!whoami.requires_typed_confirmation);
        assert!(whoami.hazards.iter().any(|h| h.code == "redis_admin_acl"));

        // Standard writes and unknown commands are mutating, each with its own hazard.
        for (query, code) in [
            ("SET k v", "redis_write"),
            ("DEL k", "redis_write"),
            ("XADD s * f v", "redis_write"),
            ("SELECT 2", "redis_select"),
            ("SOMETHINGNEW k", "redis_unknown_command"),
        ] {
            let classified = classify_query(DriverKind::Redis, query, local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{query}");
            assert_eq!(classified.verb, query.split(' ').next().unwrap(), "{query}");
            assert!(classified.hazards.iter().any(|h| h.code == code), "{query}");
        }

        // A batch is labelled by its worst command, and production adds its own hazard.
        let mixed = classify_query(DriverKind::Redis, "PING\nGET k\nFLUSHALL async", local);
        assert_eq!(mixed.risk, QueryRiskLevel::Destructive);
        assert_eq!(mixed.verb, "FLUSHALL");
        assert!(mixed.requires_typed_confirmation);
        let prod = classify_query(DriverKind::Redis, "SET k v", EnvironmentTag::Prod);
        assert_eq!(prod.risk, QueryRiskLevel::Mutating);
        assert!(prod.requires_typed_confirmation);
        assert!(prod.hazards.iter().any(|h| h.code == "prod_mutation"));

        // Text that does not parse is still ranked by the first word of each line, so a
        // destructive command is not played down, and is never a read.
        let broken = classify_query(DriverKind::Redis, "FLUSHALL \"unterminated", local);
        assert_eq!(broken.risk, QueryRiskLevel::Destructive);
        assert_eq!(broken.verb, "FLUSHALL");
        assert!(broken.hazards.iter().any(|h| h.code == "unparsable_redis"));
        let broken_read = classify_query(DriverKind::Redis, "GET \"unterminated", local);
        assert_eq!(broken_read.risk, QueryRiskLevel::Mutating);

        // Oversized text is never parsed, so it can never be verified as a read either.
        let oversized = "PING\n".repeat(MAX_REDIS_INPUT_BYTES / 5 + 1);
        let classified = classify_query(DriverKind::Redis, &oversized, local);
        assert_eq!(classified.risk, QueryRiskLevel::Mutating);
        assert!(
            classified
                .hazards
                .iter()
                .any(|h| h.code == "redis_input_too_large")
        );

        // An empty editor is no command at all (the executor refuses it).
        assert_eq!(
            classify_query(DriverKind::Redis, "  ", local).risk,
            QueryRiskLevel::SafeRead
        );

        // A long command name is cut short in the message that reports it.
        let long = classify_query(DriverKind::Redis, &format!("{} k", "X".repeat(500)), local);
        assert!(long.verb.ends_with('…'));
        assert_eq!(long.verb.chars().count(), MAX_REDIS_COMMAND_LABEL_CHARS + 1);
        assert!(long.hazards[0].message.chars().count() < 200);
    }

    #[test]
    fn redis_glob_escape_neutralises_pattern_syntax() {
        assert_eq!(redis_glob_escape("users"), "users");
        assert_eq!(redis_glob_escape("cache:user:1"), "cache:user:1");
        // Every character a `MATCH` pattern would read is escaped, backslash included.
        assert_eq!(redis_glob_escape("a*b?c"), r"a\*b\?c");
        assert_eq!(redis_glob_escape("cache[0-9]"), r"cache\[0-9\]");
        assert_eq!(redis_glob_escape(r"a\b"), r"a\\b");
    }

    #[test]
    fn redis_quoting_round_trips_through_the_parser() {
        for arg in [
            "plain",
            "",
            "with space",
            "tab\there",
            "line\nbreak",
            "carriage\rreturn",
            "both'and\"quotes",
            "back\\slash",
            "control\u{1}\u{7f}chars",
            "héllo 世界",
            "# not a comment",
            "// neither",
            "café\u{a0}nbsp",
            "trailing\u{a0}",
            "\u{85}nel",
        ] {
            let line = format!("SET k {}", redis_quote_arg(arg));
            let commands = parse_and_validate_redis_commands(&line, &redis_policy(false)).unwrap();
            assert_eq!(commands[0], ["SET", "k", arg].map(String::from), "{line:?}");
            // Formatting the line back changes nothing about the command.
            let formatted = crate::format_query::format_query(DriverKind::Redis, &line).unwrap();
            assert_eq!(
                parse_and_validate_redis_commands(&formatted, &redis_policy(false)).unwrap()[0],
                commands[0],
                "{line:?}"
            );
        }

        // Bare when nothing needs quoting; a bare backslash is literal.
        assert_eq!(redis_quote_arg("cache:user:1"), "cache:user:1");
        assert_eq!(redis_quote_arg("a\\b"), "a\\b");
        assert_eq!(redis_quote_arg(""), "\"\"");
        assert_eq!(redis_quote_arg("a b"), "\"a b\"");

        // A server-supplied name (a key prefix from the schema tree) stays inside its argument
        // and can never append a command of its own.
        for crafted in [
            "users:*\" \nFLUSHALL",
            "users:*\" MATCH * COUNT 1",
            "x' y",
            "\"); DEBUG SLEEP 100; //",
        ] {
            let line = format!("SCAN 0 MATCH {} COUNT 100", redis_quote_arg(crafted));
            let commands = parse_and_validate_redis_commands(&line, &redis_policy(true)).unwrap();
            assert_eq!(commands.len(), 1, "{line:?}");
            assert_eq!(
                commands[0],
                ["SCAN", "0", "MATCH", crafted, "COUNT", "100"].map(String::from),
                "{line:?}"
            );
        }
    }
}

/// SQLite is read with its own grammar, allow-list and limits. These pin what a readonly
/// policy lets through to the driver, and what only the PostgreSQL entry points accept.
#[cfg(test)]
mod sqlite_tests {
    use super::*;

    const READONLY: ExecutionPolicy = ExecutionPolicy {
        readonly: true,
        max_rows: 100,
        timeout_ms: 5_000,
    };

    fn readonly(sql: &str) -> Result<Vec<String>> {
        validate_sql_statements_for_driver(DriverKind::Sqlite, sql, &READONLY)
    }

    fn writable(sql: &str) -> Result<Vec<String>> {
        validate_sql_statements_for_driver(
            DriverKind::Sqlite,
            sql,
            &ExecutionPolicy {
                readonly: false,
                ..READONLY
            },
        )
    }

    fn request(namespace: &str, container: &str) -> BrowseRequest {
        BrowseRequest {
            namespace: namespace.into(),
            container: container.into(),
            filter: None,
            order_by: None,
            limit: 100,
            offset: 0,
        }
    }

    #[test]
    fn the_allow_list_is_sorted_and_free_of_what_reaches_past_the_rows() {
        let allowed = ALLOWED_SQLITE_READONLY_FUNCTIONS;
        let mut sorted = allowed.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, allowed);
        for pair in sorted.windows(2) {
            assert!(pair[0] < pair[1], "{} repeats", pair[0]);
            assert_eq!(pair[0], pair[0].to_lowercase(), "{}", pair[0]);
        }
        for wanted in [
            "abs",
            "avg",
            "cast",
            "changes",
            "char",
            "coalesce",
            "concat",
            "concat_ws",
            "count",
            "date",
            "datetime",
            "dense_rank",
            "first_value",
            "format",
            "glob",
            "group_concat",
            "hex",
            "ifnull",
            "iif",
            "instr",
            "json",
            "json_array",
            "json_array_length",
            "json_each",
            "json_error_position",
            "json_extract",
            "json_group_array",
            "json_group_object",
            "json_insert",
            "json_object",
            "json_patch",
            "json_quote",
            "json_remove",
            "json_replace",
            "json_set",
            "json_tree",
            "json_type",
            "json_valid",
            "julianday",
            "lag",
            "last_value",
            "lead",
            "length",
            "like",
            "likelihood",
            "likely",
            "lower",
            "ltrim",
            "max",
            "min",
            "nth_value",
            "ntile",
            "nullif",
            "octet_length",
            "percent_rank",
            "printf",
            "quote",
            "rank",
            "replace",
            "round",
            "row_number",
            "rtrim",
            "sign",
            "soundex",
            "sqlite_version",
            "string_agg",
            "substr",
            "substring",
            "sum",
            "time",
            "timediff",
            "total",
            "trim",
            "typeof",
            "unhex",
            "unicode",
            "unixepoch",
            "unlikely",
            "upper",
            "zeroblob",
        ] {
            assert!(
                allowed.contains(&wanted),
                "{wanted} is missing from the allow-list"
            );
        }
        for refused in [
            "load_extension",
            "fts3_tokenizer",
            "readfile",
            "writefile",
            "edit",
            "sqlite_compileoption_get",
            "sqlite_compileoption_used",
            "sqlite_source_id",
            "randomblob",
        ] {
            assert!(
                !allowed.contains(&refused),
                "{refused} must not be allow-listed"
            );
        }
    }

    #[test]
    fn a_readonly_policy_passes_reads_through_in_sqlite_syntax() {
        // The quoting of SQLite is read as such: a keyword or a quote inside a name hides
        // nothing, and `GLOB` is an operator.
        let rendered = readonly(
            "select id, json_extract(payload, '$.a'), strftime('%Y', at), row_number() over (order by id) \
             from [logs] where `type` glob 'x*' and [it's] is not null",
        )
        .unwrap();
        assert_eq!(rendered.len(), 1);
        for kept in [
            "json_extract(payload, '$.a')",
            "strftime('%Y', at)",
            "row_number() OVER (ORDER BY id)",
            "FROM [logs]",
            "WHERE `type` GLOB 'x*'",
            "[it's] IS NOT NULL",
        ] {
            assert!(
                rendered[0].contains(kept),
                "{kept} missing from {}",
                rendered[0]
            );
        }
        // Each statement of a batch is checked on its own, `EXPLAIN` outlines a read, and the
        // one function that reads the connection's state is allowed.
        assert_eq!(
            readonly("SELECT 1; SELECT changes(); EXPLAIN QUERY PLAN SELECT * FROM t")
                .unwrap()
                .len(),
            3
        );
        for read in [
            "SELECT iif(x, 1, 0), ifnull(y, ''), coalesce(z, 'none') FROM t",
            "SELECT group_concat(name, ','), total(amount), string_agg(name) FROM t",
            "SELECT lag(x) OVER (ORDER BY at), lead(x) OVER (ORDER BY at), first_value(x) OVER () FROM t",
            "SELECT value, key FROM json_each('[{\"a\": 1}]')",
            "SELECT printf('%d', x), typeof(x), unicode(name), unhex('FF'), zeroblob(4), hex(x)",
            "SELECT date('now'), time('now'), strftime('%Y-%m', 'now'), julianday('now'), \
             unixepoch(), timediff('2020', '2021')",
            "SELECT sqlite_version()",
        ] {
            // `last_insert_rowid()` and friends that read the connection's state stay off it.
            assert!(readonly(read).is_ok(), "{read}: {:?}", readonly(read));
        }
    }

    #[test]
    fn a_readonly_policy_refuses_every_function_that_reaches_past_the_rows() {
        for call in [
            "load_extension('/tmp/evil')",
            "fts3_tokenizer('simple')",
            "readfile('/etc/hosts')",
            "writefile('/tmp/qdx', 'x')",
            "edit('/etc/hosts')",
            "sqlite_compileoption_get(1)",
            "sqlite_compileoption_used('DEBUG')",
            "sqlite_source_id()",
            "randomblob(1000000000)",
            "random()",
        ] {
            for sql in [
                format!("SELECT {call}"),
                format!("SELECT 1 FROM t WHERE x IN (SELECT {call})"),
                format!("WITH c AS (SELECT {call}) SELECT * FROM c"),
                format!("SELECT * FROM t ORDER BY {call}"),
            ] {
                let err = readonly(&sql).unwrap_err();
                assert!(
                    err.to_string().contains("not on the readonly allow-list"),
                    "{sql}: {err}"
                );
            }
        }
        // SQLite resolves no qualified call to a builtin, so no qualifier is accepted, even
        // one naming the builtin's own schema on PostgreSQL.
        for sql in [
            "SELECT temp.count(*)",
            "SELECT \"main\".\"abs\"(-1)",
            "SELECT evil.sqlite_version()",
            "SELECT pg_catalog.length(x) FROM t",
        ] {
            let err = readonly(sql).unwrap_err();
            assert!(err.to_string().contains("schema-qualified"), "{sql}: {err}");
        }
        // The allow-list is the readonly rule: a policy that may write calls anything.
        assert_eq!(
            writable("SELECT load_extension('/tmp/evil')").unwrap(),
            ["SELECT load_extension('/tmp/evil')"]
        );
    }

    #[test]
    fn a_readonly_policy_refuses_every_statement_but_a_query() {
        for sql in [
            "INSERT INTO t VALUES (1)",
            "REPLACE INTO t VALUES (1)",
            "UPDATE t SET x = 1 WHERE id = 1",
            "DELETE FROM t WHERE id = 1",
            "CREATE TABLE t (x)",
            "CREATE INDEX i ON t(x)",
            "CREATE VIEW v AS SELECT 1",
            "CREATE TRIGGER tr AFTER INSERT ON t BEGIN INSERT INTO u VALUES (1); END",
            "DROP TABLE t",
            "DROP VIEW v",
            "DROP INDEX i",
            "DROP TRIGGER tr",
            "ALTER TABLE t ADD COLUMN y TEXT",
            "ALTER TABLE t RENAME TO u",
            "ALTER TABLE t DROP COLUMN y",
            "ATTACH DATABASE '/tmp/other.db' AS other",
            "ATTACH ':memory:' AS other",
            "DETACH DATABASE other",
            "DETACH other",
            "VACUUM",
            "VACUUM main",
            "VACUUM INTO '/tmp/copy.db'",
            "VACUUM main INTO '/tmp/copy.db'",
            "PRAGMA user_version = 7",
            "PRAGMA journal_mode = OFF",
            "PRAGMA table_info(t)",
            "PRAGMA user_version",
            "REINDEX",
            "REINDEX t",
            "ANALYZE",
            "ANALYZE t",
            "SAVEPOINT sp",
            "RELEASE SAVEPOINT sp",
            "RELEASE sp",
            "ROLLBACK TO SAVEPOINT sp",
            "BEGIN",
            "BEGIN IMMEDIATE",
            "START TRANSACTION",
            "COMMIT",
            "END",
            "ROLLBACK",
            "SHOW TABLES",
            "EXPLAIN TABLE t",
        ] {
            let err = readonly(sql).unwrap_err();
            assert!(
                matches!(err, QdxError::ReadOnlyViolation(_) | QdxError::Query(_)),
                "{sql}: {err}"
            );
        }
        // The same statements are ordinary writes under a policy that allows them.
        for sql in [
            "INSERT INTO t VALUES (1)",
            "DELETE FROM t",
            "PRAGMA user_version = 7",
            "VACUUM",
            "ANALYZE",
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
        ] {
            assert_eq!(writable(sql).unwrap(), [sql], "{sql}");
        }
        // `ATTACH` is refused even under a writable policy.
        assert!(writable("ATTACH DATABASE '/tmp/other.db' AS other").is_err());
        // `REPLACE INTO` is SQLite's spelling of `INSERT OR REPLACE`, and is rendered as that.
        assert_eq!(
            writable("REPLACE INTO t VALUES (1)").unwrap(),
            ["INSERT OR REPLACE INTO t VALUES (1)"]
        );
    }

    #[test]
    fn the_input_bounds_run_before_anything_is_parsed() {
        let oversized = format!("SELECT '{}'", "x".repeat(MAX_SQL_INPUT_BYTES));
        assert!(
            readonly(&oversized)
                .unwrap_err()
                .to_string()
                .contains("input limit")
        );

        let brackets = MAX_SQL_PAREN_DEPTH + 1;
        let deep = format!("SELECT {} 1 {}", "(".repeat(brackets), ")".repeat(brackets));
        assert!(
            readonly(&deep)
                .unwrap_err()
                .to_string()
                .contains("nesting exceeds"),
            "parentheses"
        );

        // `GLOB` and `MATCH` nest like the boolean operators and are counted like them.
        let chain = format!(
            "SELECT a GLOB 'x' {}",
            "OR a GLOB 'x' ".repeat(MAX_SQL_OPERATOR_TOKENS)
        );
        assert!(
            readonly(&chain)
                .unwrap_err()
                .to_string()
                .contains("operator limit"),
            "operators"
        );

        // A chain short enough for the token limit still has to fit the depth limit.
        let nested = format!("SELECT 1{}", " + 1".repeat(100));
        assert!(
            readonly(&nested)
                .unwrap_err()
                .to_string()
                .contains("nesting exceeds"),
            "expression depth: {:?}",
            readonly(&nested)
        );

        // A string literal two lexers could split differently is refused, not guessed at,
        // and the refusal names the engine that would have run it.
        let err = readonly(r"SELECT 'it\'s'").unwrap_err().to_string();
        assert!(
            err.contains("SQL parser and SQLite could lex differently"),
            "{err}"
        );
        assert!(readonly("SELECT 'a\\' OR 1=1 --'").is_err());
        assert!(readonly("SELECT 'it''s'").is_ok());

        // This parser reads `0x1F` as a blob where SQLite reads a number: refused instead of
        // run as something other than what was written.
        for sql in [
            "SELECT * FROM t WHERE x = 0x1F",
            "SELECT * FROM t WHERE x IN (1, 0X10)",
        ] {
            let err = readonly(sql).unwrap_err();
            assert!(err.to_string().contains("hexadecimal"), "{sql}: {err}");
        }
        readonly("SELECT * FROM t WHERE x = 31").unwrap();
    }

    #[test]
    fn the_rendering_is_what_a_caller_gets_to_run() {
        // Keywords normalized, comments gone, a stacked statement handed back on its own.
        assert_eq!(
            writable("select 1 -- a note\n; /* another */ update t set x = 2 where id = 1")
                .unwrap(),
            ["SELECT 1", "UPDATE t SET x = 2 WHERE id = 1"]
        );
        // Parameters are left to the driver to bind.
        assert_eq!(
            readonly("SELECT :name, @at, $dollar, ?1").unwrap(),
            ["SELECT :name, @at, $dollar, ?1"]
        );
        assert!(readonly("").is_err());
        assert!(readonly("   ;  ").is_err());
    }

    #[test]
    fn filters_and_browse_queries_are_read_with_the_sqlite_grammar() {
        assert_eq!(
            validate_sql_where_clause_for_driver(DriverKind::Sqlite, "WHERE [type] GLOB 'x*'")
                .unwrap(),
            "[type] GLOB 'x*'"
        );
        for refused in [
            "x = 1; DROP TABLE t",
            "x = 1 --",
            "x = 1 /* */ OR 1 = 1",
            "load_extension('x') IS NOT NULL",
            "x = 0x1F",
        ] {
            assert!(
                validate_sql_where_clause_for_driver(DriverKind::Sqlite, refused).is_err(),
                "{refused}"
            );
        }

        let built = build_sql_browse_query_for_driver(
            DriverKind::Sqlite,
            &request("main", "users"),
            &READONLY,
        )
        .unwrap();
        assert_eq!(
            built.sql,
            "SELECT * FROM \"main\".\"users\" LIMIT 101 OFFSET 0"
        );
        assert!(!built.has_user_limit);

        // A crafted name stays one identifier on both sides of the dot.
        let hostile = request(
            "main\".\"users\"; ATTACH DATABASE 'x' AS y; --",
            "t\"); VACUUM INTO 'x'; --",
        );
        let built =
            build_sql_browse_query_for_driver(DriverKind::Sqlite, &hostile, &READONLY).unwrap();
        assert_eq!(
            built.sql,
            "SELECT * FROM \"main\"\".\"\"users\"\"; ATTACH DATABASE 'x' AS y; --\".\"t\"\"); \
             VACUUM INTO 'x'; --\" LIMIT 101 OFFSET 0"
        );

        // The policy's row cap bounds the browse, and a filter or order of the caller's is
        // vetted like any other statement.
        let mut large = request("main", "t");
        large.limit = 10_000;
        assert!(
            build_sql_browse_query_for_driver(DriverKind::Sqlite, &large, &READONLY)
                .unwrap()
                .sql
                .ends_with("LIMIT 101 OFFSET 0")
        );
        for (filter, order_by) in [
            (Some("1 = 1; DROP TABLE t"), None),
            (Some("load_extension('x') IS NOT NULL"), None),
            (None, Some("id; VACUUM INTO 'x'")),
            (Some("id IN (1) --"), None),
        ] {
            let mut crafted = request("main", "t");
            crafted.filter = filter.map(ToString::to_string);
            crafted.order_by = order_by.map(ToString::to_string);
            assert!(
                build_sql_browse_query_for_driver(DriverKind::Sqlite, &crafted, &READONLY).is_err(),
                "{filter:?} {order_by:?}"
            );
        }
    }

    #[test]
    fn the_postgres_entry_points_still_read_postgres() {
        assert!(validate_sql_statements("SELECT 1", &READONLY).is_ok());
        // A dollar-quoted string is PostgreSQL's; read by SQLite's grammar the same text is a
        // named parameter, and is rendered as exactly that.
        assert!(validate_sql_statements("SELECT $tag$hi$tag$", &READONLY).is_ok());
        assert_eq!(
            readonly("SELECT $tag$hi$tag$").unwrap(),
            ["SELECT $tag$hi$tag$"]
        );
        assert!(validate_sql_where_clause("status = 'active'").is_ok());
        assert!(build_sql_browse_query("public.users", None, None, 10, 0).is_ok());
        assert!(check_sql_input_limits("SELECT 0x1F").is_ok());
        // Under the same policy, each dialect allows what is its own.
        assert!(validate_sql_statements("SELECT [it's] FROM t", &READONLY).is_err());
        assert!(readonly("SELECT [it's] FROM t").is_ok());
    }

    #[test]
    fn a_driver_without_sql_gets_an_error_rather_than_somebody_elses_grammar() {
        for driver in [DriverKind::Mongo, DriverKind::Redis] {
            assert!(matches!(
                validate_sql_statements_for_driver(driver, "SELECT 1", &READONLY),
                Err(QdxError::UnsupportedDriver(_))
            ));
            assert!(matches!(
                validate_sql_where_clause_for_driver(driver, "x = 1"),
                Err(QdxError::UnsupportedDriver(_))
            ));
            assert!(matches!(
                build_sql_browse_query_for_driver(driver, &request("main", "t"), &READONLY),
                Err(QdxError::UnsupportedDriver(_))
            ));
            assert!(matches!(
                check_sql_input_limits_for_driver(driver, "SELECT 1"),
                Err(QdxError::UnsupportedDriver(_))
            ));
        }
    }

    #[test]
    fn sqlite_statements_are_classified_by_risk() {
        let local = EnvironmentTag::Local;
        for (sql, risk, verb) in [
            ("SELECT * FROM t", QueryRiskLevel::SafeRead, "SELECT"),
            (
                "SELECT load_extension('x')",
                QueryRiskLevel::Mutating,
                "SELECT (UNVERIFIED)",
            ),
            (
                "SELECT randomblob(16)",
                QueryRiskLevel::Mutating,
                "SELECT (UNVERIFIED)",
            ),
            (
                "INSERT INTO t VALUES (1)",
                QueryRiskLevel::Mutating,
                "INSERT",
            ),
            // Parsed as the `INSERT OR REPLACE` it is.
            (
                "REPLACE INTO t VALUES (1)",
                QueryRiskLevel::Mutating,
                "INSERT",
            ),
            (
                "UPDATE t SET x = 1 WHERE id = 1",
                QueryRiskLevel::Mutating,
                "UPDATE",
            ),
            (
                "DELETE FROM t WHERE id = 1",
                QueryRiskLevel::Mutating,
                "DELETE",
            ),
            (
                "ALTER TABLE t ADD COLUMN y TEXT",
                QueryRiskLevel::Mutating,
                "ALTER",
            ),
            ("CREATE TABLE t (x)", QueryRiskLevel::Mutating, "CREATE"),
            (
                "ATTACH DATABASE 'b.db' AS b",
                QueryRiskLevel::Destructive,
                "ATTACH",
            ),
            (
                "VACUUM INTO 'copy.db'",
                QueryRiskLevel::Destructive,
                "VACUUM INTO",
            ),
            ("DROP TABLE t", QueryRiskLevel::Destructive, "DROP"),
            (
                "ALTER TABLE t DROP COLUMN y",
                QueryRiskLevel::Destructive,
                "ALTER DROP",
            ),
            ("DELETE FROM t", QueryRiskLevel::Destructive, "DELETE"),
            ("UPDATE t SET x = 1", QueryRiskLevel::Destructive, "UPDATE"),
            // Known to SQLite but not to its grammar here: read from the keywords.
            (
                "DETACH DATABASE other",
                QueryRiskLevel::Destructive,
                "DETACH",
            ),
            (
                "detach database other",
                QueryRiskLevel::Destructive,
                "DETACH",
            ),
            (
                "VACUUM main INTO 'copy.db'",
                QueryRiskLevel::Destructive,
                "VACUUM INTO",
            ),
            (
                "PRAGMA user_version = 7",
                QueryRiskLevel::Mutating,
                "PRAGMA",
            ),
            (
                "PRAGMA journal_mode = OFF",
                QueryRiskLevel::Mutating,
                "PRAGMA",
            ),
            ("VACUUM", QueryRiskLevel::Mutating, "VACUUM"),
            ("REINDEX", QueryRiskLevel::Mutating, "REINDEX"),
            ("ANALYZE", QueryRiskLevel::Mutating, "ANALYZE"),
            ("BEGIN", QueryRiskLevel::Mutating, "BEGIN"),
            ("COMMIT", QueryRiskLevel::Mutating, "COMMIT"),
            ("ROLLBACK", QueryRiskLevel::Mutating, "ROLLBACK"),
            ("SAVEPOINT sp", QueryRiskLevel::Mutating, "SAVEPOINT"),
            ("RELEASE SAVEPOINT sp", QueryRiskLevel::Mutating, "RELEASE"),
            // Not SQLite at all, or not anything: never a safe read.
            ("SHOW TABLES", QueryRiskLevel::Mutating, "SHOW"),
            ("SELECT (", QueryRiskLevel::Mutating, "SQL"),
            (
                "garbage that is not sql at all",
                QueryRiskLevel::Mutating,
                "SQL",
            ),
        ] {
            let classified = classify_query(DriverKind::Sqlite, sql, local);
            assert_eq!(
                (classified.risk, classified.verb.as_str()),
                (risk, verb),
                "{sql}"
            );
        }
        // One bad statement in a batch is the risk of the batch.
        let mixed = classify_query(
            DriverKind::Sqlite,
            "SELECT 1; SELECT 2; ATTACH DATABASE 'b.db' AS b",
            local,
        );
        assert_eq!(mixed.risk, QueryRiskLevel::Destructive);
        assert_eq!(mixed.verb, "ATTACH");
    }
}

/// The DuckDB dialect: what a readonly call may run, what it may not, and how a statement's
/// danger is read off it.
#[cfg(test)]
mod duckdb_tests {
    use super::*;

    const READONLY: ExecutionPolicy = ExecutionPolicy {
        readonly: true,
        max_rows: 100,
        timeout_ms: 5_000,
    };

    fn readonly(sql: &str) -> Result<Vec<String>> {
        validate_sql_statements_for_driver(DriverKind::DuckDb, sql, &READONLY)
    }

    fn writable(sql: &str) -> Result<Vec<String>> {
        validate_sql_statements_for_driver(
            DriverKind::DuckDb,
            sql,
            &ExecutionPolicy {
                readonly: false,
                ..READONLY
            },
        )
    }

    fn request(namespace: &str, container: &str) -> BrowseRequest {
        BrowseRequest {
            namespace: namespace.into(),
            container: container.into(),
            filter: None,
            order_by: None,
            limit: 100,
            offset: 0,
        }
    }

    /// The functions that read files, reach other servers, or run what a string says.
    fn calls_outside_the_database() -> Vec<String> {
        [
            "read_csv",
            "read_csv_auto",
            "read_parquet",
            "read_json",
            "read_json_auto",
            "read_ndjson",
            "read_ndjson_auto",
            "read_text",
            "read_blob",
            "read_xlsx",
            "glob",
            "sniff_csv",
            "parquet_metadata",
            "parquet_schema",
            "parquet_file_metadata",
            "sqlite_scan",
            "sqlite_attach",
            "postgres_scan",
            "postgres_attach",
            "mysql_scan",
            "http_get",
            "httpfs",
            "iceberg_scan",
            "delta_scan",
            "query",
            "query_table",
            "getvariable",
            "current_setting",
            "duckdb_secrets",
            "duckdb_settings",
            "duckdb_extensions",
            "which_secret",
            "list_aggregate",
            "nextval",
            "currval",
            "repeat",
            "space",
            "random",
            "uuid",
            "gen_random_uuid",
            "setseed",
            "json_execute_serialized_sql",
            "getenv",
        ]
        .iter()
        .flat_map(|name| {
            [
                format!("SELECT * FROM {name}('/etc/passwd', 'x')"),
                format!("SELECT {name}('x') FROM t"),
            ]
        })
        .collect()
    }

    #[test]
    fn the_duckdb_allow_list_is_sorted_and_names_only_what_a_read_may_call() {
        let allowed = ALLOWED_DUCKDB_READONLY_FUNCTIONS;
        let mut sorted = allowed.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, allowed);
        for pair in sorted.windows(2) {
            assert!(pair[0] < pair[1], "{} repeats", pair[0]);
            assert_eq!(pair[0], pair[0].to_lowercase(), "{}", pair[0]);
        }
        for wanted in [
            "abs",
            "avg",
            "cast",
            "coalesce",
            "concat",
            "count",
            "current_database",
            "current_schema",
            "current_schemas",
            "duckdb_columns",
            "duckdb_constraints",
            "duckdb_databases",
            "duckdb_indexes",
            "duckdb_schemas",
            "duckdb_tables",
            "duckdb_views",
            "hash",
            "json_extract",
            "json_extract_string",
            "lag",
            "lead",
            "list_transform",
            "map",
            "md5",
            "now",
            "row_number",
            "sha256",
            "strftime",
            "struct_pack",
            "sum",
            "try_cast",
            "version",
        ] {
            assert!(
                allowed.binary_search(&wanted).is_ok(),
                "{wanted} must be allow-listed"
            );
        }
        for call in calls_outside_the_database() {
            let name = call
                .trim_start_matches("SELECT * FROM ")
                .trim_start_matches("SELECT ")
                .split('(')
                .next()
                .unwrap();
            assert!(
                !allowed.contains(&name),
                "{name} must not be allow-listed"
            );
        }
    }

    #[test]
    fn duckdb_readonly_runs_verified_reads_and_renders_them() {
        let run = |sql| readonly(sql);
        assert_eq!(run("select  1 ;").unwrap(), ["SELECT 1"]);
        assert_eq!(
            run("SELECT id, name FROM main.users WHERE id = $1 ORDER BY name LIMIT 10").unwrap(),
            ["SELECT id, name FROM main.users WHERE id = $1 ORDER BY name LIMIT 10"]
        );
        // DuckDB's own syntax: lists, structs and maps, lambdas, casts, `FROM` first.
        for sql in [
            "SELECT [1, 2, 3] AS l, {'a': 1, 'b': 'x'} AS s, MAP {'k': 1} AS m",
            "SELECT list_transform([1, 2], x -> x * 2) AS doubled",
            "SELECT l -> 1 AS first, s.a AS a, m['k'] AS v",
            "SELECT id::VARCHAR, CAST(id AS BIGINT), TRY_CAST(name AS INTEGER) FROM users",
            "FROM users SELECT id, name",
            "SELECT id, row_number() OVER (PARTITION BY kind ORDER BY id) AS n FROM users",
            "SELECT kind, count(*) AS n FROM users GROUP BY ALL ORDER BY ALL",
            "SELECT * FROM users QUALIFY row_number() OVER (PARTITION BY kind ORDER BY id) = 1",
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 10) SELECT sum(x) FROM c",
            "SELECT u.id, o.total FROM users u JOIN orders o USING (id)",
            "SELECT u.* FROM users u SEMI JOIN rates r USING (id)",
            "SELECT u.* FROM users u ANTI JOIN rates r USING (id)",
            "SELECT u.* FROM users u, UNNEST([1, 2]) AS r(x)",
            "SELECT id FROM users UNION ALL BY NAME SELECT id FROM archived",
            "SELECT id, tags FROM users WHERE list_contains(tags, 'a') AND name ILIKE '%x%'",
            r#"SELECT '{"a": [1, 2]}'::JSON -> 'a' AS a, json_extract_string(j, '$.k') AS k FROM users"#,
            "SELECT strftime(ts, '%Y-%m-%d') AS day, date_trunc('month', ts) AS m FROM events",
            "SELECT unnest([1, 2]) AS x",
            "SELECT * EXCLUDE (secret) REPLACE (length(name) AS name_len) FROM users",
            "SELECT x FROM (VALUES (1), (2)) t(x)",
            "SELECT range(0, 10) AS r",
            "SELECT * FROM duckdb_tables()",
            "SELECT database_name FROM duckdb_databases() WHERE NOT internal",
            "SELECT current_database() AS db, current_schema() AS schema, version() AS v",
            "EXPLAIN SELECT * FROM users",
            "EXPLAIN (FORMAT JSON) SELECT * FROM users WHERE id = 1",
            "EXPLAIN ANALYZE SELECT * FROM users",
            "DESCRIBE users",
            "SHOW TABLES",
            "SELECT * FROM information_schema.tables WHERE table_schema = 'main'",
            "SELECT count(*) FROM \"main\".\"users\" WHERE \"name\" = 'it''s'",
            "SELECT id FROM users -- a comment\n/* another */ WHERE id = 0x1F",
            "SELECT id FROM users TABLESAMPLE 10 PERCENT",
        ] {
            let statements = run(sql).unwrap_or_else(|err| panic!("{sql}: {err}"));
            assert_eq!(statements.len(), 1, "{sql}");
            assert_eq!(
                classify_query(DriverKind::DuckDb, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{sql}"
            );
        }
        // Several statements are still bounded in number, and each is rendered on its own.
        let statements = readonly("SELECT 1; SELECT 2").unwrap();
        assert_eq!(statements, ["SELECT 1", "SELECT 2"]);
    }

    #[test]
    fn duckdb_readonly_refuses_what_reaches_outside_the_database() {
        for call in calls_outside_the_database() {
            let err = readonly(&call)
                .err()
                .unwrap_or_else(|| panic!("{call} went through"));
            assert!(
                err.to_string().contains("not on the readonly allow-list"),
                "{call}: {err}"
            );
            // Such a call is never rated a safe read either.
            assert_ne!(
                classify_query(DriverKind::DuckDb, &call, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{call}"
            );
        }
        // A file named where a table goes is refused under every policy: DuckDB reads the file
        // at that path as a table, and the write policies permit no such thing through a name.
        for sql in [
            "SELECT * FROM '/etc/passwd'",
            "FROM 'x.parquet' SELECT *",
            "SELECT * FROM t JOIN 's3://bucket/x.parquet' USING (id)",
            "SELECT * FROM 'a.csv' a, 'b.csv' b",
            "SELECT * FROM (SELECT * FROM 'a.csv')",
        ] {
            for err in [readonly(sql).err(), writable(sql).err()] {
                let err = err.unwrap_or_else(|| panic!("{sql} went through"));
                assert!(err.to_string().contains("string literal"), "{sql}: {err}");
            }
            assert_ne!(
                classify_query(DriverKind::DuckDb, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{sql}"
            );
        }
        // A qualified call is a macro of that schema, whatever allow-listed leaf it ends in.
        for sql in [
            "SELECT evil.count(*) FROM t",
            "SELECT main.version()",
            "SELECT public.lower('x')",
            "SELECT * FROM main.read_csv('x')",
        ] {
            let err = readonly(sql).err().unwrap_or_else(|| panic!("{sql} went through"));
            assert!(
                matches!(err, QdxError::ReadOnlyViolation(_)),
                "{sql}: {err}"
            );
        }
    }

    #[test]
    fn duckdb_readonly_refuses_every_statement_but_a_query() {
        for (sql, refused_by) in [
            ("INSERT INTO t VALUES (1)", "not permitted in readonly mode"),
            ("UPDATE t SET x = 1 WHERE x = 2", "not permitted in readonly mode"),
            ("DELETE FROM t WHERE x = 1", "not permitted in readonly mode"),
            ("TRUNCATE t", "not permitted in readonly mode"),
            ("MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET x = s.x", "not permitted in readonly mode"),
            ("CREATE TABLE t(x INTEGER)", "not permitted in readonly mode"),
            ("CREATE MACRO m(a) AS a + 1", "not permitted in readonly mode"),
            ("CREATE SECRET s (TYPE S3, KEY_ID 'k', SECRET 'v')", "not permitted in readonly mode"),
            ("DROP TABLE t", "not permitted in readonly mode"),
            ("ALTER TABLE t ADD COLUMN y INTEGER", "not permitted in readonly mode"),
            ("COPY t TO '/tmp/x.csv' (HEADER)", "not permitted in readonly mode"),
            ("COPY t FROM '/tmp/x.csv'", "not permitted in readonly mode"),
            ("ATTACH '/tmp/other.duckdb' AS other", "not permitted in readonly mode"),
            ("DETACH other", "not permitted in readonly mode"),
            // The grammar has no `EXPORT` / `IMPORT DATABASE` and no `CHECKPOINT`: nothing is
            // parsed, so nothing is rendered either.
            ("EXPORT DATABASE '/tmp/out'", "sql parser error"),
            ("IMPORT DATABASE '/tmp/in'", "sql parser error"),
            ("INSTALL httpfs", "not permitted in readonly mode"),
            ("LOAD json", "not permitted in readonly mode"),
            ("PRAGMA database_list", "not permitted in readonly mode"),
            ("SET threads = 2", "not permitted in readonly mode"),
            ("RESET threads", "not permitted in readonly mode"),
            ("USE other", "not permitted in readonly mode"),
            ("CHECKPOINT", "sql parser error"),
            ("FORCE CHECKPOINT", "sql parser error"),
            ("CALL pragma_version()", "not permitted in readonly mode"),
            ("VACUUM", "not permitted in readonly mode"),
            ("ANALYZE", "not permitted in readonly mode"),
            ("BEGIN", "not permitted in readonly mode"),
            ("COMMIT", "not permitted in readonly mode"),
            ("SET VARIABLE v = 1", "sql parser error"),
            ("COMMENT ON TABLE t IS 'x'", "sql parser error"),
            ("CREATE TEMP TABLE t(x INTEGER)", "not permitted in readonly mode"),
            ("SHOW all", "not permitted in readonly mode"),
            ("SELECT * FROM t INTO new_table", "sql parser error"),
            (
                "WITH c AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM c",
                "not permitted in readonly mode",
            ),
        ] {
            let err = readonly(sql).err().unwrap_or_else(|| panic!("{sql} went through"));
            assert!(
                err.to_string().contains(refused_by),
                "{sql}: {err}"
            );
        }
    }

    #[test]
    fn duckdb_classification_reads_the_danger_off_the_statement() {
        let local = EnvironmentTag::Local;
        let risk = |sql| classify_query(DriverKind::DuckDb, sql, local);
        assert_eq!(risk("SELECT 1").risk, QueryRiskLevel::SafeRead);
        assert_eq!(risk("DESCRIBE t").risk, QueryRiskLevel::SafeRead);
        assert_eq!(risk("SHOW TABLES").risk, QueryRiskLevel::SafeRead);
        assert_eq!(risk("EXPLAIN SELECT 1").risk, QueryRiskLevel::SafeRead);
        for sql in [
            "ATTACH 'other.duckdb' AS other",
            "DETACH other",
            "EXPORT DATABASE '/tmp/out'",
            "IMPORT DATABASE '/tmp/in'",
            "INSTALL httpfs",
            "LOAD httpfs",
            "DROP TABLE t",
            "TRUNCATE t",
            "CHECKPOINT",
            "FORCE CHECKPOINT",
            "DELETE FROM t",
            "UPDATE t SET x = 1",
        ] {
            assert_eq!(risk(sql).risk, QueryRiskLevel::Destructive, "{sql}");
        }
        // A `COPY` the grammar reads is ranked with the writes it moves, as it is for
        // PostgreSQL; keyword evidence of one the grammar cannot read is still destructive
        // (see `COPY ` in the fallback list above).
        for sql in [
            "COPY t TO '/tmp/x.csv'",
            "COPY (SELECT 1) TO 'x' (FORMAT CSV)",
        ] {
            let classified = risk(sql);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
            assert_eq!(classified.verb, "COPY", "{sql}");
        }
        for (sql, verb) in [
            ("INSERT INTO t VALUES (1)", "INSERT"),
            ("UPDATE t SET x = 1 WHERE id = 2", "UPDATE"),
            ("SET threads = 2", "SET"),
            ("PRAGMA database_list", "PRAGMA"),
            ("USE other", "USE"),
        ] {
            let classified = risk(sql);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
            assert_eq!(classified.verb, verb, "{sql}");
        }
        // A query is only a safe read while every function it calls is allow-listed.
        let unverified = risk("SELECT * FROM read_csv('/etc/passwd')");
        assert_eq!(unverified.risk, QueryRiskLevel::Mutating);
        assert_eq!(unverified.verb, "SELECT (UNVERIFIED)");
        assert_eq!(risk("SHOW all").risk, QueryRiskLevel::Mutating);
        // What the parser cannot read is never a safe read, and keyword evidence of a
        // destructive statement still raises the risk.
        assert_eq!(risk("nonsense ,,").risk, QueryRiskLevel::Mutating);
        assert_eq!(risk("").risk, QueryRiskLevel::SafeRead);
    }

    #[test]
    fn duckdb_refuses_a_backslash_in_a_string_however_it_is_read() {
        for sql in [
            r"SELECT 'a\nb'",
            r"SELECT 'a\'b'",
            "SELECT 'it''s \\\\ fine'",
            r#"UPDATE t SET name = 'C:\new' WHERE id = 1"#,
        ] {
            let err = readonly(sql)
                .err()
                .or_else(|| writable(sql).err())
                .unwrap_or_else(|| panic!("{sql} went through"));
            // A backslash before a quote is caught by the two-readings check, any other by
            // the outright refusal of a backslash; both name DuckDB.
            let text = err.to_string();
            assert!(
                text.contains("backslash inside a string literal")
                    || text.contains("backslash-quote sequence"),
                "{sql}: {text}"
            );
            assert!(text.contains("DuckDB"), "{sql}: {text}");
        }
        // A doubled quote and a chr() call write the same characters with no backslash.
        assert_eq!(readonly("SELECT 'it''s'").unwrap(), ["SELECT 'it''s'"]);
        assert_eq!(readonly("SELECT chr(92)").unwrap(), ["SELECT chr(92)"]);
        // A backslash outside a string literal is an ordinary character of the query.
        assert_eq!(
            readonly(r"SELECT a / b, x / y FROM t").unwrap(),
            [r"SELECT a / b, x / y FROM t"]
        );
    }

    #[test]
    fn duckdb_reads_lists_not_bracket_names_and_no_hash_comments() {
        // A `[` opens a list for DuckDB, so `[name]` is a one-element list, never a name;
        // `#` starts no comment, so what follows one is a syntax error.
        assert_eq!(readonly("SELECT [name] FROM t").unwrap(), ["SELECT [name] FROM t"]);
        assert_eq!(
            readonly("SELECT [1, 2] AS l FROM t WHERE id = ANY([1, 2])").unwrap(),
            ["SELECT [1, 2] AS l FROM t WHERE id = ANY([1, 2])"]
        );
        assert!(readonly("SELECT name FROM t # WHERE x = 1").is_err());
        // The parser reads a backtick as a quote, as the scanner does, so the two agree on
        // where such a name ends; DuckDB itself refuses a backtick, so nothing comes of it.
        assert_eq!(
            readonly("SELECT `a -- b` FROM t").unwrap(),
            ["SELECT `a -- b` FROM t"]
        );
        assert_ne!(
            classify_query(DriverKind::DuckDb, "SELECT name FROM t # WHERE x = 1", EnvironmentTag::Local)
                .risk,
            QueryRiskLevel::SafeRead
        );
        assert_eq!(
            readonly("SELECT name FROM t -- WHERE x = 1\nWHERE id = 1").unwrap(),
            ["SELECT name FROM t WHERE id = 1"]
        );
    }

    #[test]
    fn duckdb_browse_query_is_built_and_verified() {
        let mut req = request("main", "users");
        req.filter = Some("id = 1".into());
        req.order_by = Some("name DESC".into());
        req.limit = 50;
        req.offset = 10;
        let built = build_sql_browse_query_for_driver(DriverKind::DuckDb, &req, &READONLY).unwrap();
        // One row more than asked for, which is how the driver proves the cap was hit.
        assert_eq!(
            built.sql,
            "SELECT * FROM \"main\".\"users\" WHERE id = 1 ORDER BY name DESC LIMIT 51 OFFSET 10"
        );
        let mut large = request("main", "users");
        large.limit = 1_000_000;
        let built = build_sql_browse_query_for_driver(DriverKind::DuckDb, &large, &READONLY).unwrap();
        assert!(built.sql.contains("LIMIT 101"), "{}", built.sql);

        // DuckDB's own predicates read with its grammar.
        assert_eq!(
            validate_sql_where_clause_for_driver(DriverKind::DuckDb, "WHERE tags = ['a', 'b']").unwrap(),
            "tags = ['a', 'b']"
        );
        for refused in [
            "WHERE id = 1; DROP TABLE t",
            "WHERE id = 1 -- x",
            "WHERE id = 1 /* x */",
            "WHERE list_contains(tags, read_csv('x'))",
        ] {
            assert!(
                validate_sql_where_clause_for_driver(DriverKind::DuckDb, refused).is_err(),
                "{refused}"
            );
        }

        // A name out to append a call of its own stays one identifier.
        let hostile = request("main", "users\"; ATTACH 'x' AS y; --");
        build_sql_browse_query_for_driver(DriverKind::DuckDb, &hostile, &READONLY).unwrap();
    }

    #[test]
    fn duckdb_writable_policy_still_bounds_and_reverifies_what_it_runs() {
        // Under a write policy the readonly rules do not apply, but the batch is still
        // bounded, rendered, and re-verified as exactly what was parsed.
        assert_eq!(
            writable("select  1 ;").unwrap(),
            ["SELECT 1"]
        );
        assert_eq!(
            writable("INSERT INTO t (id) VALUES (1), (2)").unwrap(),
            ["INSERT INTO t (id) VALUES (1), (2)"]
        );
        assert!(writable("SELECT * FROM read_csv('x.csv')").is_err());
        assert!(writable("").is_err());
        assert!(writable("nonsense ,,").is_err());
        assert!(check_sql_input_limits_for_driver(DriverKind::DuckDb, &format!("{} k", "X".repeat(200_000))).is_err());
    }
}

/// The ClickHouse dialect: what a readonly call may run, what no call may, and how a
/// statement's danger is read off it.
#[cfg(test)]
mod clickhouse_tests {
    use super::*;

    const READONLY: ExecutionPolicy = ExecutionPolicy {
        readonly: true,
        max_rows: 100,
        timeout_ms: 5_000,
    };

    #[test]
    fn the_clickhouse_lists_are_sorted_and_split_what_a_read_may_call() {
        let allowed = ALLOWED_CLICKHOUSE_READONLY_FUNCTIONS;
        let forbidden = CLICKHOUSE_FORBIDDEN_FUNCTIONS;
        for list in [allowed, forbidden] {
            let mut sorted = list.to_vec();
            sorted.sort_unstable();
            assert_eq!(sorted, list);
            for pair in list.windows(2) {
                assert!(pair[0] < pair[1], "{} repeats", pair[0]);
                assert_eq!(pair[0], pair[0].to_lowercase(), "{}", pair[0]);
            }
        }
        // What no call may use is not offered to a readonly one either.
        for name in forbidden {
            assert!(!allowed.contains(name), "{name} is on both lists");
        }
        for wanted in [
            "abs",
            "arrayjoin",
            "avg",
            "cast",
            "concat",
            "count",
            "countif",
            "currentdatabase",
            "currentuser",
            "lower",
            "map",
            "quantile",
            "sum",
            "timezone",
            "tostring",
            "uniq",
            "version",
        ] {
            assert!(
                allowed.contains(&wanted),
                "{wanted} is missing from the allow-list"
            );
        }
        for refused in [
            "dictget",
            "dicthas",
            "file",
            "format",
            "generaterandom",
            "input",
            "numbers",
            "rand",
            "remote",
            "s3",
            "sleep",
            "sleepeachrow",
            "throwif",
            "url",
            "zeros",
        ] {
            assert!(
                !allowed.contains(&refused),
                "{refused} must not be allow-listed"
            );
        }
    }

    /// Every function of the forbidden list, as a table function and as a scalar one.
    fn clickhouse_calls_outside_the_query() -> Vec<String> {
        CLICKHOUSE_FORBIDDEN_FUNCTIONS
            .iter()
            .flat_map(|name| {
                [
                    format!("SELECT * FROM {name}('https://leak.internal/x', 'CSV', 's String')"),
                    format!("SELECT {name}('https://leak.internal/x')"),
                ]
            })
            .collect()
    }

    #[test]
    fn clickhouse_readonly_runs_verified_reads_and_renders_them() {
        let run = |sql| validate_sql_statements_for_driver(DriverKind::ClickHouse, sql, &READONLY);
        assert_eq!(run("select  1 ;").unwrap(), ["SELECT 1"]);
        assert_eq!(run("SELECT 1; SELECT 2").unwrap(), ["SELECT 1", "SELECT 2"]);
        for sql in [
            "SELECT count() FROM analytics.events WHERE kind = 'click'",
            "SELECT uniq(user_id), countIf(kind = 'click'), round(avg(latency), 2) FROM \
             analytics.events GROUP BY user_id HAVING count() > 10 ORDER BY user_id DESC LIMIT 10 \
             OFFSET 5",
            "SELECT arrayJoin([1, 2, 3]), toTypeName(toDateTime64(ts, 3))",
            "SELECT `weird name` FROM `db`.`t`",
            "SELECT 'it''s' AS s, x - -1 FROM t",
            "SELECT x FROM t1 UNION ALL SELECT x FROM t2",
            "SELECT x FROM t WHERE id GLOBAL IN (SELECT id FROM u)",
            "SELECT x FROM t PREWHERE y = 1 WHERE z = 2",
            "WITH s AS (SELECT 1 AS x) SELECT x FROM s",
            "SELECT 1 -- a comment\n, 2",
            "SELECT * FROM system.tables WHERE database = 'analytics'",
            "SHOW TABLES FROM analytics",
            "DESCRIBE TABLE analytics.events",
            "EXPLAIN SELECT * FROM analytics.events",
            "EXPLAIN ANALYZE SELECT * FROM analytics.events",
        ] {
            let statements = run(sql).unwrap_or_else(|err| panic!("{sql}: {err}"));
            assert_eq!(statements.len(), 1, "{sql}: {statements:?}");
        }

        let mut refused = clickhouse_calls_outside_the_query();
        refused.extend(
            [
                // A table "name" that is an address or a path reads from outside as well.
                "SELECT * FROM `https://ch.internal/data.csv`",
                "SELECT * FROM `/var/lib/clickhouse/user_files/x.csv`",
                // The result goes to a file on the server, or in a form qdx did not choose.
                "SELECT 1 INTO OUTFILE '/tmp/out.csv'",
                "SELECT * FROM analytics.events FORMAT CSV",
                // Settings could undo the limits the call runs under.
                "SELECT * FROM analytics.events SETTINGS max_threads = 1",
                "SELECT sleep(1)",
                "SELECT sleepEachRow(10) FROM analytics.events",
                "SELECT throwIf(1)",
                "SELECT dictGet('d', 'c', toUInt64(1))",
                "SELECT * FROM numbers(10)",
                "SELECT * FROM zeros(10)",
                "SELECT * FROM generateRandom()",
                "SELECT format('{} {}', 'a', 'b')",
                "SELECT arrayReduce('sum', [1, 2])",
                "SELECT arrayMap(x -> sleep(x), [1, 2])",
                "SELECT rand()",
                // A qualified call names something of the caller's, not a builtin.
                "SELECT public.lower('A')",
                // Matched without regard to case or quoting.
                "SELECT \"FILE\"('/etc/passwd')",
                "SELECT SLEEP(1)",
                "SELECT * FROM `s3Cluster`('c', 'https://leak.internal/')",
                // One write anywhere in the batch refuses the batch.
                "SELECT 1; DROP TABLE analytics.events",
                "SELECT 1; SET max_threads = 1",
                "SYSTEM RELOAD DICTIONARIES",
                "SYSTEM SHUTDOWN",
                "KILL QUERY WHERE query_id = '1'",
                "ATTACH TABLE analytics.events",
                "DETACH TABLE analytics.events",
                "TRUNCATE TABLE analytics.events",
                "OPTIMIZE TABLE analytics.events FINAL",
                "EXCHANGE TABLES a AND b",
                "RENAME TABLE a TO b",
                "ALTER TABLE analytics.events ADD COLUMN x UInt8",
                "CREATE TABLE analytics.x (a UInt8) ENGINE = Memory",
                "INSERT INTO analytics.events VALUES (1)",
                "GRANT ALL ON *.* TO alice",
                "REVOKE ALL ON *.* FROM alice",
                "SET max_threads = 1",
                "USE analytics",
                "SELECT * FROM analytics.events FOR UPDATE",
            ]
            .map(str::to_string),
        );
        for sql in &refused {
            let err = run(sql)
                .err()
                .unwrap_or_else(|| panic!("{sql} went through"));
            assert!(
                matches!(err, QdxError::ReadOnlyViolation(_) | QdxError::Query(_)),
                "{sql}: {err}"
            );
        }
    }

    #[test]
    fn clickhouse_never_runs_what_reaches_outside_the_query_whatever_the_policy() {
        let writable = ExecutionPolicy {
            readonly: false,
            ..READONLY
        };
        let run = |sql| validate_sql_statements_for_driver(DriverKind::ClickHouse, sql, &writable);
        let mut refused = clickhouse_calls_outside_the_query();
        refused.extend(
            [
                // Statements the readonly walker never looks at.
                "INSERT INTO analytics.events SELECT * FROM s3('https://leak.internal/x')",
                "INSERT INTO FUNCTION file('/tmp/out.csv', 'CSV') SELECT * FROM analytics.events",
                "CREATE TABLE analytics.copy ENGINE = Memory AS SELECT * FROM remote('h', 'd', 't')",
                "DELETE FROM analytics.events WHERE id IN (SELECT id FROM `input`('id UInt8'))",
                "SELECT * FROM `https://ch.internal/data.csv`",
                "SELECT 1 INTO OUTFILE '/tmp/out.csv'",
                "SELECT 1 FORMAT CSV",
            ]
            .map(str::to_string),
        );
        for sql in &refused {
            let err = run(sql)
                .err()
                .unwrap_or_else(|| panic!("{sql} went through"));
            assert!(matches!(err, QdxError::Query(_)), "{sql}: {err}");
        }
        // A write that stays inside the database is a write like any other, and a query may
        // change its own settings when the call may change data.
        for sql in [
            "INSERT INTO analytics.events VALUES (1)",
            "CREATE TABLE analytics.x (a UInt8) ENGINE = Memory",
            "DELETE FROM analytics.events WHERE id = 1",
            "SELECT sleep(1)",
            "SELECT * FROM numbers(10)",
            "SELECT * FROM analytics.events SETTINGS max_threads = 1",
        ] {
            run(sql).unwrap_or_else(|err| panic!("{sql}: {err}"));
        }
    }

    #[test]
    fn clickhouse_classification_reads_the_danger_off_the_statement() {
        let local = EnvironmentTag::Local;
        let read = classify_query(
            DriverKind::ClickHouse,
            "SELECT version() FROM system.tables",
            local,
        );
        assert_eq!(read.risk, QueryRiskLevel::SafeRead);
        assert!(read.hazards.is_empty(), "{:?}", read.hazards);

        for (sql, risk, verb) in [
            (
                "DROP TABLE analytics.events",
                QueryRiskLevel::Destructive,
                "DROP",
            ),
            (
                "TRUNCATE TABLE analytics.events",
                QueryRiskLevel::Destructive,
                "TRUNCATE",
            ),
            (
                "KILL QUERY WHERE query_id = '1'",
                QueryRiskLevel::Destructive,
                "KILL",
            ),
            // Not in the grammar: the keyword says what it would do.
            ("SYSTEM SHUTDOWN", QueryRiskLevel::Destructive, "SYSTEM"),
            (
                "DETACH TABLE analytics.events",
                QueryRiskLevel::Destructive,
                "DETACH",
            ),
            (
                "OPTIMIZE TABLE analytics.events FINAL",
                QueryRiskLevel::Mutating,
                "OPTIMIZE",
            ),
            (
                "INSERT INTO analytics.events VALUES (1)",
                QueryRiskLevel::Mutating,
                "INSERT",
            ),
            ("SET max_threads = 1", QueryRiskLevel::Mutating, "SET"),
            ("USE analytics", QueryRiskLevel::Mutating, "USE"),
            (
                "SELECT * FROM analytics.events SETTINGS max_threads = 1",
                QueryRiskLevel::Mutating,
                "QUERY (WRITE)",
            ),
            (
                "SELECT sleep(1)",
                QueryRiskLevel::Mutating,
                "SELECT (UNVERIFIED)",
            ),
        ] {
            let classified = classify_query(DriverKind::ClickHouse, sql, local);
            assert_eq!(classified.risk, risk, "{sql}: {:?}", classified.hazards);
            assert_eq!(classified.verb, verb, "{sql}");
        }

        // What reaches past the query is flagged by name, as a table function or a scalar one.
        for sql in [
            "SELECT * FROM file('/etc/passwd')",
            "SELECT s3('https://leak.internal/')",
            "SELECT * FROM remoteSecure('10.0.0.1', 'db', 't')",
        ] {
            let classified = classify_query(DriverKind::ClickHouse, sql, local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
            let flagged = classified.hazards.iter().any(|hazard| {
                hazard.code == "mutating_query_clause" && hazard.message.contains("never permitted")
            });
            assert!(flagged, "{sql}: {:?}", classified.hazards);
        }
    }

    #[test]
    fn clickhouse_browse_query_is_built_and_verified() {
        let build = |request: &BrowseRequest| {
            build_sql_browse_query_for_driver(DriverKind::ClickHouse, request, &READONLY)
        };
        let request = BrowseRequest {
            namespace: "analytics".into(),
            container: "events".into(),
            filter: Some("WHERE kind = 'click'".into()),
            order_by: Some("ts DESC".into()),
            limit: 20,
            offset: 0,
        };
        let built = build(&request).unwrap();
        assert_eq!(
            built.sql,
            r#"SELECT * FROM "analytics"."events" WHERE kind = 'click' ORDER BY ts DESC LIMIT 21 OFFSET 0"#
        );
        assert!(!built.has_user_limit);

        // A crafted name stays one identifier.
        let hostile = BrowseRequest {
            namespace: "a\"b".into(),
            container: "events\"; DROP TABLE events; --".into(),
            filter: None,
            order_by: None,
            limit: 5,
            offset: 0,
        };
        let built = build(&hostile).unwrap();
        assert_eq!(
            built.sql,
            r#"SELECT * FROM "a""b"."events""; DROP TABLE events; --" LIMIT 6 OFFSET 0"#
        );

        for (filter, order_by) in [
            (Some("1 = 1 --"), None),
            (Some("1 = 1; DROP TABLE events"), None),
            (None, Some("ts DESC; DROP TABLE events")),
            (
                Some("1 = 1) UNION ALL SELECT * FROM s3('https://leak.internal/') --"),
                None,
            ),
            (Some("kind = 'click' SETTINGS max_threads = 1"), None),
            (Some("SELECT * FROM file('/etc/passwd')"), None),
            (Some("SELECT * FROM analytics.events FORMAT CSV"), None),
        ] {
            let crafted = BrowseRequest {
                filter: filter.map(str::to_string),
                order_by: order_by.map(str::to_string),
                ..request.clone()
            };
            assert!(build(&crafted).is_err(), "{filter:?} {order_by:?}");
        }

        assert_eq!(
            validate_sql_where_clause_for_driver(DriverKind::ClickHouse, "WHERE kind = 'click'")
                .unwrap(),
            "kind = 'click'"
        );
        for refused in [
            "kind = 'click' --",
            "1 = 1; DROP TABLE events",
            "1 = 1) UNION ALL SELECT * FROM url('https://leak.internal/') --",
        ] {
            assert!(
                validate_sql_where_clause_for_driver(DriverKind::ClickHouse, refused).is_err(),
                "{refused}"
            );
        }
        assert!(
            check_sql_input_limits_for_driver(
                DriverKind::ClickHouse,
                &format!("SELECT {}", "(".repeat(MAX_SQL_PAREN_DEPTH + 1))
            )
            .is_err()
        );
        assert!(
            check_sql_input_limits_for_driver(
                DriverKind::ClickHouse,
                &format!("SELECT {}", " + 1".repeat(MAX_SQL_OPERATOR_TOKENS + 1))
            )
            .is_err()
        );
    }
}

/// The MySQL and MariaDB dialect: what a readonly call may run, what no call may, how its
/// comments and literals are read, and how a statement's danger is read off it.
#[cfg(test)]
mod mysql_tests {
    use super::*;

    const READONLY: ExecutionPolicy = ExecutionPolicy {
        readonly: true,
        max_rows: 100,
        timeout_ms: 5_000,
    };
    const WRITABLE: ExecutionPolicy = ExecutionPolicy {
        readonly: false,
        max_rows: 100,
        timeout_ms: 5_000,
    };

    fn run(driver: DriverKind, sql: &str, policy: &ExecutionPolicy) -> Result<Vec<String>> {
        validate_sql_statements_for_driver(driver, sql, policy)
    }

    fn request(namespace: &str, container: &str) -> BrowseRequest {
        BrowseRequest {
            namespace: namespace.into(),
            container: container.into(),
            filter: None,
            order_by: None,
            limit: 100,
            offset: 0,
        }
    }

    /// Calls the MySQL grammar never offers a readonly statement, whatever hides them.
    fn refused_calls() -> Vec<String> {
        [
            "SELECT LOAD_FILE('/etc/passwd')",
            "SELECT load_file('/etc/passwd') FROM t",
            "SELECT `load_file`('/etc/passwd')",
            "SELECT mysql.load_file('/etc/passwd')",
            "SELECT public.lower(a) FROM t",
            "SELECT SLEEP(10)",
            "SELECT BENCHMARK(1000000, MD5('x'))",
            "SELECT GET_LOCK('a', 10)",
            "SELECT RELEASE_LOCK('a')",
            "SELECT RELEASE_ALL_LOCKS()",
            "SELECT IS_FREE_LOCK('a')",
            "SELECT IS_USED_LOCK('a')",
            "SELECT SYS_EXEC('id')",
            "SELECT sys_exec('id')",
            "SELECT SYS_EVAL('id')",
            "SELECT MASTER_POS_WAIT('a', 1)",
            "SELECT SOURCE_POS_WAIT('a', 1)",
            "SELECT WAIT_FOR_EXECUTED_GTIM_SET('a')",
            "SELECT NAME_CONST('a', 1)",
            "SELECT RAND(), UUID(), UUID_SHORT()",
            "SELECT LAST_INSERT_ID(1), FOUND_ROWS()",
            "SELECT PASSWORD('x')",
            "SELECT REPEAT('x', 1 << 40), SPACE(1 << 40)",
            "SELECT my_function(a) FROM t",
            // However deep the call hides.
            "SELECT (SELECT load_file('/x'))",
            "SELECT a FROM t WHERE b = (SELECT sleep(1))",
            "SELECT @v := sleep(1)",
            "SELECT @v := load_file('/x')",
            "SELECT GROUP_CONCAT(load_file('/x')) FROM t",
            "SELECT MAX(a) OVER () FROM t ORDER BY sleep(1)",
            "SELECT CASE WHEN a THEN load_file('/x') ELSE b END FROM t",
            "SELECT * FROM t1 JOIN t2 ON t1.a = get_lock('x', 1)",
            "SELECT * FROM t WHERE MATCH(a) AGAINST ('x') OR sleep(1)",
            "WITH c AS (SELECT sleep(1) AS x) SELECT x FROM c",
            "SELECT * FROM JSON_TABLE('[]', '$' COLUMNS (x INT PATH '$')) jt WHERE sleep(1)",
            // An optimizer hint is an expression of the query too, and could change its limits.
            "SELECT /*+ MAX_EXECUTION_TIME(1000) */ * FROM t",
            "SELECT /*+ SET_VAR(max_execution_time = 0) */ * FROM t",
            // The expressions of a `SHOW` the server evaluates.
            "SHOW COLUMNS FROM t WHERE Field = sleep(1)",
            "SHOW TABLES WHERE Tables_in_shop = load_file('/x')",
            "SHOW VARIABLES WHERE Value = (SELECT sleep(1))",
        ]
        .map(ToString::to_string)
        .to_vec()
    }

    /// Statements a readonly policy refuses outright.
    fn refused_statements() -> Vec<String> {
        [
            "SELECT * FROM t INTO OUTFILE '/tmp/out.csv'",
            "SELECT * FROM t INTO DUMPFILE '/tmp/out.csv'",
            "SELECT a INTO @v FROM t",
            "SELECT 1 INTO OUTFILE 'x'",
            "LOAD DATA INFILE '/etc/passwd' INTO TABLE t",
            "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t",
            "HANDLER t OPEN",
            "HANDLER t READ FIRST",
            "CALL p()",
            "CALL p",
            "PREPARE s FROM 'SELECT 1'",
            "PREPARE s AS SELECT 1",
            "EXECUTE s",
            "EXECUTE s USING @a",
            "DEALLOCATE PREPARE s",
            "LOCK TABLES t READ",
            "LOCK TABLES t WRITE",
            "UNLOCK TABLES",
            "FLUSH TABLES",
            "FLUSH TABLES WITH READ LOCK",
            "FLUSH PRIVILEGES",
            "RESET MASTER",
            "PURGE BINARY LOGS TO 'bin.001'",
            "KILL 5",
            "KILL QUERY 5",
            "GRANT ALL ON *.* TO 'a'@'b'",
            "REVOKE ALL ON *.* FROM 'a'@'b'",
            "SET @v = 1",
            "SET SESSION max_execution_time = 0",
            "SET GLOBAL max_connections = 1",
            "SET NAMES utf8mb4",
            "USE shop",
            "CREATE TABLE t (a INT)",
            "CREATE TEMPORARY TABLE t (a INT)",
            "DROP TABLE t",
            "DROP DATABASE shop",
            "ALTER TABLE t ADD COLUMN b INT",
            "TRUNCATE TABLE t",
            "TRUNCATE t",
            "INSERT INTO t VALUES (1)",
            "INSERT INTO t SET a = 1",
            "UPDATE t SET a = 1 WHERE id = 1",
            "DELETE FROM t WHERE id = 1",
            "REPLACE INTO t VALUES (1)",
            "SELECT * FROM t FOR UPDATE",
            "SELECT * FROM t FOR UPDATE SKIP LOCKED",
            "SELECT * FROM t FOR SHARE",
            "SELECT * FROM t FOR SHARE NOWAIT",
            "START TRANSACTION",
            "START TRANSACTION READ ONLY",
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT s",
            "ANALYZE TABLE t",
            "SHOW PROCESSLIST",
            "SHOW FULL PROCESSLIST",
            "SHOW BINARY LOGS",
            "SHOW BINLOG EVENTS",
            "SHOW MASTER STATUS",
            "SHOW BINARY LOG STATUS",
            "SHOW SLAVE STATUS",
            "SHOW REPLICA STATUS",
            "SHOW ALL SLAVES STATUS",
            "SHOW ENGINE INNODB STATUS",
            "EXPLAIN ANALYZE UPDATE t SET a = 1",
            "EXPLAIN DELETE FROM t",
            "EXPLAIN FORMAT=JSON FOR CONNECTION 5",
            "SELECT * FROM t PROCEDURE ANALYSE()",
            "SELECT * FROM t LOCK IN SHARE MODE",
            "SELECT * FROM information_schema.TABLES WHERE TABLE_NAME = load_file('/x')",
        ]
        .map(ToString::to_string)
        .to_vec()
    }

    #[test]
    fn the_mysql_allow_list_is_sorted_and_names_only_what_a_read_may_call() {
        let allowed = ALLOWED_MYSQL_READONLY_FUNCTIONS;
        let mut sorted = allowed.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, allowed);
        for pair in allowed.windows(2) {
            assert!(pair[0] < pair[1], "{} repeats", pair[0]);
            assert_eq!(pair[0], pair[0].to_lowercase(), "{}", pair[0]);
        }
        for wanted in [
            "abs",
            "avg",
            "cast",
            "concat",
            "convert",
            "count",
            "current_user",
            "connection_id",
            "database",
            "date_add",
            "group_concat",
            "if",
            "json_extract",
            "json_object",
            "lower",
            "now",
            "row_count",
            "row_number",
            "substr",
            "sum",
            "user",
            "version",
        ] {
            assert!(
                allowed.contains(&wanted),
                "{wanted} is missing from the allow-list"
            );
        }
        for refused in [
            "benchmark",
            "get_lock",
            "is_free_lock",
            "is_used_lock",
            "last_insert_id",
            "load_file",
            "master_pos_wait",
            "name_const",
            "password",
            "rand",
            "release_all_locks",
            "release_lock",
            "repeat",
            "sleep",
            "source_pos_wait",
            "sys_eval",
            "sys_exec",
            "uuid",
            "wait_for_executed_gtid_set",
        ] {
            assert!(!allowed.contains(&refused), "{refused} is allow-listed");
        }
        // Not a builtin of both servers, so a server could resolve it to a stored function.
        for not_a_builtin_everywhere in ["lcase", "ucase", "any_value", "json_value"] {
            assert!(
                !allowed.contains(&not_a_builtin_everywhere),
                "{not_a_builtin_everywhere} is allow-listed"
            );
        }
    }

    #[test]
    fn mysql_readonly_runs_verified_reads_and_renders_them() {
        for driver in [DriverKind::Mysql, DriverKind::MariaDb] {
            let readonly = |sql| run(driver, sql, &READONLY);
            for sql in [
                "SELECT 1",
                "SELECT VERSION(), DATABASE(), CURRENT_USER(), USER(), CONNECTION_ID(), \
                 ROW_COUNT()",
                "SELECT `select`, `from` FROM `db`.`order` WHERE a = 'it''s' ORDER BY 1 LIMIT 5",
                "SELECT COUNT(*) FROM shop.orders",
                "SELECT a, CHAR_LENGTH(b), CONCAT(a, CHAR(92)), IFNULL(c, 0) FROM t",
                "SELECT NOW() + INTERVAL 1 DAY, DATE_ADD(d, INTERVAL 1 DAY), EXTRACT(YEAR FROM d)",
                "SELECT IF(a, b, c), CASE WHEN a THEN b ELSE c END FROM t",
                "WITH c AS (SELECT 1 AS x) SELECT x FROM c",
                "SELECT ROW_NUMBER() OVER (PARTITION BY a ORDER BY b) FROM t",
                "SELECT CAST(a AS CHAR(10)), CONVERT(a USING utf8mb4), BINARY 'a'",
                "SELECT JSON_EXTRACT(a, '$.x'), JSON_OBJECT('k', 1) FROM t",
                "SELECT (SELECT MAX(b) FROM u), EXISTS (SELECT 1) FROM t",
                "SELECT a FROM t WHERE b IN (SELECT c FROM u) AND d = ANY (SELECT 1)",
                "SELECT 0x1F + 0, X'1F', b'0101'",
                "SELECT DATE '2020-01-01', TIME '10:00:00', TIMESTAMP '2020-01-01 10:00:00'",
                "SELECT * FROM t WHERE MATCH(a) AGAINST ('x' IN BOOLEAN MODE)",
                "SELECT * FROM JSON_TABLE('[1]', '$[*]' COLUMNS (x INT PATH '$')) jt",
                "SELECT a FROM t GROUP BY a HAVING COUNT(*) > 1",
                "SELECT SUM(a) OVER w FROM t WINDOW w AS (PARTITION BY b)",
                "SELECT @@version, @@SESSION.sql_mode, @v",
                "SELECT \"it's\", \"a string\" FROM t",
                "SELECT `a``b` FROM t",
                "SELECT 1 --1\nUNION SELECT 2",
                "SELECT 1 # trailing comment\n",
                "SELECT 1 -- trailing comment\n",
                "SELECT /*!50700 version() */",
                "EXPLAIN SELECT 1",
                "EXPLAIN FORMAT=JSON SELECT * FROM t WHERE a = 1",
                "EXPLAIN ANALYZE SELECT version()",
                "DESCRIBE SELECT 1",
                "DESCRIBE shop.t",
                "EXPLAIN t",
                "SHOW TABLES",
                "SHOW FULL TABLES FROM shop LIKE 'a%'",
                "SHOW TABLES IN shop",
                "SHOW COLUMNS FROM shop.t",
                "SHOW FULL COLUMNS FROM t IN shop LIKE 'id%'",
                "SHOW CREATE TABLE shop.t",
                "SHOW CREATE VIEW v",
                "SHOW CREATE PROCEDURE shop.p",
                "SHOW VARIABLES LIKE 'version%'",
                "SHOW @@version",
                "SHOW ENGINES",
                "SHOW PLUGINS",
                "SHOW PRIVILEGES",
                "SHOW GRANTS",
                "SHOW WARNINGS",
                "SHOW ERRORS",
                "SHOW TRIGGERS",
                "SHOW PROCEDURE STATUS",
            ] {
                readonly(sql).unwrap_or_else(|err| panic!("{driver} {sql:?}: {err}"));
            }

            // Only the statement the policy hands back runs: its own rendering, which keeps
            // MySQL's names and operators as the server reads them.
            assert_eq!(
                readonly("select `db`.`t`.`a`, b from `db`.`t` where c = 'it''s' limit 5").unwrap(),
                ["SELECT `db`.`t`.`a`, b FROM `db`.`t` WHERE c = 'it''s' LIMIT 5"]
            );
            // A `#` comment is dropped with the rest of its line, `--1` is two minus signs,
            // a hex integer is written as the hex string MySQL treats the same, `&&` is AND.
            assert_eq!(readonly("SELECT 1 # hide this").unwrap(), ["SELECT 1"]);
            assert_eq!(readonly("SELECT 1 --1").unwrap(), ["SELECT 1 - -1"]);
            assert_eq!(
                readonly("SELECT 0x1F, 1 && 1").unwrap(),
                ["SELECT X'1F', 1 AND 1"]
            );
            assert_eq!(readonly("SELECT 'a' 'b'").unwrap(), ["SELECT 'ab'"]);
            assert_eq!(
                readonly("show tables from shop like 'a%'").unwrap(),
                ["SHOW TABLES FROM shop LIKE 'a%'"]
            );

            let refused = refused_calls();
            let statements = refused_statements();
            for sql in refused.iter().chain(statements.iter()) {
                let err = readonly(sql)
                    .err()
                    .unwrap_or_else(|| panic!("{sql} went through"));
                // Refused by a rule, or because the grammar has no such statement at all.
                assert!(
                    matches!(err, QdxError::ReadOnlyViolation(_) | QdxError::Query(_)),
                    "{sql}: {err:?}"
                );
            }

            // The refusal says what was refused.
            let err = readonly("SELECT load_file('/etc/passwd')").unwrap_err();
            assert!(err.to_string().contains("function 'load_file'"), "{err}");
            let err = readonly("SELECT mysql.count(*)").unwrap_err();
            assert!(err.to_string().contains("schema-qualified"), "{err}");
            let err = readonly("SELECT * FROM t FOR UPDATE").unwrap_err();
            assert!(err.to_string().contains("row-locking"), "{err}");
            let err = readonly("KILL QUERY 5").unwrap_err();
            assert!(err.to_string().contains("statement 'KILL'"), "{err}");
            let err = readonly("SET SESSION max_execution_time = 0").unwrap_err();
            assert!(err.to_string().contains("statement 'SET'"), "{err}");
            let err = readonly("USE shop").unwrap_err();
            assert!(err.to_string().contains("statement 'USE'"), "{err}");
        }
    }

    #[test]
    fn mysql_refuses_a_backslash_in_a_string_however_it_is_read() {
        for driver in [DriverKind::Mysql, DriverKind::MariaDb] {
            for sql in [
                // A quote the two readings disagree on.
                "SELECT 'a\\' OR sleep(1) -- '",
                "SELECT * FROM t WHERE a = 'x\\' OR 1 = 1 -- '",
                "SELECT \"a\\\"b\" FROM t",
                "SELECT 'it\\'s'",
                // An escape sequence: a newline while NO_BACKSLASH_ESCAPES is off, two
                // characters while it is on.
                "SELECT 'a\\nb'",
                "SELECT * FROM t WHERE a LIKE '%\\%'",
                "SELECT '\\\\'",
                // Both readings agree on what is code, yet the string holds a backslash.
                "SELECT 'a\\''b'",
                // Refused on the rendering as well, wherever the backslash came from.
                "SELECT CONCAT('\\\\', 'x')",
                // Only a quote a backslash hides tells the readings apart inside a name.
                "SELECT `a\\`b` FROM t",
            ] {
                for policy in [&READONLY, &WRITABLE] {
                    let err = run(driver, sql, policy)
                        .err()
                        .unwrap_or_else(|| panic!("{sql} went through"));
                    assert!(
                        matches!(err, QdxError::ReadOnlyViolation(_)),
                        "{sql}: {err:?}"
                    );
                    assert!(err.to_string().contains("backslash"), "{sql}: {err}");
                }
                assert!(
                    validate_sql_where_clause_for_driver(driver, "a = '\\nb'").is_err(),
                    "{sql}"
                );
                let mut crafted = request("shop", "t");
                crafted.filter = Some("a = '\\nb'".to_string());
                assert!(build_sql_browse_query_for_driver(driver, &crafted, &READONLY).is_err());
            }
            // The character is written without a backslash instead.
            assert_eq!(
                run(driver, "SELECT CONCAT('a', CHAR(92), 'nb')", &READONLY).unwrap(),
                ["SELECT CONCAT('a', CHAR(92), 'nb')"]
            );
            // Inside a name a backslash escapes nothing, so it needs no refusal there.
            assert_eq!(
                run(driver, "SELECT `a\\b` FROM t", &READONLY).unwrap(),
                ["SELECT `a\\b` FROM t"]
            );
            // Under the other dialects a backslash in a literal means what it says.
            for (other, sql) in [
                (DriverKind::Postgres, "SELECT 'a\\nb'"),
                (DriverKind::Sqlite, "SELECT 'a\\nb'"),
                (DriverKind::ClickHouse, "SELECT 'a\\nb'"),
            ] {
                run(other, sql, &READONLY).unwrap_or_else(|err| panic!("{other} {sql}: {err}"));
            }
        }
    }

    #[test]
    fn mysql_reads_hash_comments_and_double_dash_the_way_the_server_does() {
        for driver in [DriverKind::Mysql, DriverKind::MariaDb] {
            // A `#` or a `-- ` comment would cut a browse short of the LIMIT appended after
            // it, so neither is accepted in a filter clause.
            for clause in [
                "a = 1 #",
                "a = 1 # LIMIT 1",
                "a = 1 -- ",
                "a = 1 --",
                "a = 1 /* x */",
            ] {
                let err = validate_sql_where_clause_for_driver(driver, clause).unwrap_err();
                assert!(
                    err.to_string().contains("comments are not permitted"),
                    "{clause}: {err}"
                );
                let mut crafted = request("shop", "t");
                crafted.filter = Some(clause.to_string());
                assert!(
                    build_sql_browse_query_for_driver(driver, &crafted, &READONLY).is_err(),
                    "{clause}"
                );
            }
            // `--1` is not a comment: its operators are counted like any others.
            let chain = format!("SELECT 1{}", "--1".repeat(MAX_SQL_OPERATOR_TOKENS));
            assert!(check_sql_input_limits_for_driver(driver, &chain).is_err());
            let commented = format!("SELECT 1 # {}", "1+1".repeat(MAX_SQL_OPERATOR_TOKENS));
            assert!(check_sql_input_limits_for_driver(driver, &commented).is_ok());
            // A `#` hides nesting from the count, as it hides it from the server.
            let nested = format!("SELECT 1 # {}", "(".repeat(MAX_SQL_PAREN_DEPTH + 1));
            assert!(check_sql_input_limits_for_driver(driver, &nested).is_ok());
            assert!(
                check_sql_input_limits_for_driver(
                    driver,
                    &format!("SELECT 1 /* {} */", "(".repeat(MAX_SQL_PAREN_DEPTH + 1))
                )
                .is_ok(),
                "a block comment hides the nesting from the server as well"
            );
            // The same text uncommented is refused, so the comments are what hid it.
            assert!(
                check_sql_input_limits_for_driver(
                    driver,
                    &format!("SELECT 1 {}", "(".repeat(MAX_SQL_PAREN_DEPTH + 1))
                )
                .is_err()
            );
            // The other dialects have no `#` comment: there it is an operator to count.
            assert!(check_sql_input_limits_for_driver(DriverKind::Postgres, &commented).is_err());
        }
    }

    #[test]
    fn mysql_never_runs_what_no_policy_allows() {
        for driver in [DriverKind::Mysql, DriverKind::MariaDb] {
            for sql in [
                "SELECT * FROM t INTO OUTFILE '/tmp/out.csv'",
                "SELECT * FROM t INTO DUMPFILE '/tmp/out.csv'",
                "LOAD DATA INFILE '/etc/passwd' INTO TABLE t",
                "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t",
                "HANDLER t OPEN",
                "PURGE BINARY LOGS TO 'bin.001'",
                "DO SLEEP(1)",
                "SELECT * FROM t PROCEDURE ANALYSE()",
                "SELECT /*! SLEEP(1) */ 1",
                "EXPLAIN FORMAT=JSON FOR CONNECTION 5",
                "SELECT * FROM t LOCK IN SHARE MODE",
            ] {
                let err = run(driver, sql, &WRITABLE)
                    .err()
                    .unwrap_or_else(|| panic!("{sql} went through"));
                assert!(matches!(err, QdxError::Query(_)), "{sql}: {err:?}");
            }
            // A call that may change data may also change the session, hold locks, and call
            // what a readonly call may not.
            for sql in [
                "SELECT SLEEP(1)",
                "SELECT LOAD_FILE('/etc/passwd')",
                "SELECT /*+ SET_VAR(max_execution_time = 0) */ * FROM t",
                "SELECT a INTO @v FROM t",
                "SELECT @v := 1",
                "SET SESSION max_execution_time = DEFAULT",
                "SET NAMES utf8mb4",
                "USE shop",
                "INSERT INTO t VALUES (1), (2)",
                "INSERT INTO t SET a = 1",
                "REPLACE INTO t VALUES (1)",
                "UPDATE t SET a = 1 WHERE id < 10",
                "DELETE FROM t WHERE id < 10",
                "CREATE TABLE t (a INT)",
                "ALTER TABLE t ADD COLUMN b INT",
                "DROP TABLE t",
                "TRUNCATE TABLE t",
                "CALL p()",
                "EXECUTE s",
                "DEALLOCATE PREPARE s",
                "LOCK TABLES t WRITE",
                "UNLOCK TABLES",
                "FLUSH TABLES",
                "KILL QUERY 5",
                "GRANT SELECT ON shop.* TO 'a'@'b'",
                "REVOKE SELECT ON shop.* FROM 'a'@'b'",
                "ANALYZE TABLE t",
                "START TRANSACTION READ ONLY",
                "SHOW PROCESSLIST",
                "SHOW BINARY LOGS",
                "SHOW SLAVE STATUS",
            ] {
                run(driver, sql, &WRITABLE).unwrap_or_else(|err| panic!("{sql}: {err}"));
            }
            // Readonly bounds a batch by its statement count.
            let batch = vec!["SELECT 1"; MAX_READONLY_STATEMENTS + 1].join("; ");
            assert!(run(driver, &batch, &READONLY).is_err());
        }
    }

    #[test]
    fn mysql_classification_reads_the_danger_off_the_statement() {
        let local = EnvironmentTag::Local;
        for driver in [DriverKind::Mysql, DriverKind::MariaDb] {
            let read = classify_query(driver, "SELECT version() FROM `db`.`t`", local);
            assert_eq!(read.risk, QueryRiskLevel::SafeRead);
            assert!(read.hazards.is_empty(), "{:?}", read.hazards);

            for (sql, risk, verb) in [
                ("DROP TABLE t", QueryRiskLevel::Destructive, "DROP"),
                ("DROP DATABASE shop", QueryRiskLevel::Destructive, "DROP"),
                ("TRUNCATE TABLE t", QueryRiskLevel::Destructive, "TRUNCATE"),
                ("TRUNCATE t", QueryRiskLevel::Destructive, "TRUNCATE"),
                ("KILL 5", QueryRiskLevel::Destructive, "KILL"),
                ("KILL QUERY 5", QueryRiskLevel::Destructive, "KILL"),
                (
                    "GRANT ALL ON *.* TO 'a'@'b'",
                    QueryRiskLevel::Destructive,
                    "GRANT/REVOKE",
                ),
                (
                    "REVOKE ALL ON *.* FROM 'a'@'b'",
                    QueryRiskLevel::Destructive,
                    "GRANT/REVOKE",
                ),
                // Not in the grammar: the keyword says what it would do.
                (
                    "PURGE BINARY LOGS TO 'bin.001'",
                    QueryRiskLevel::Destructive,
                    "PURGE",
                ),
                ("DELETE FROM t", QueryRiskLevel::Destructive, "DELETE"),
                ("UPDATE t SET a = 1", QueryRiskLevel::Destructive, "UPDATE"),
                (
                    "REPLACE INTO t VALUES (1)",
                    QueryRiskLevel::Destructive,
                    "REPLACE",
                ),
                (
                    "INSERT INTO t VALUES (1)",
                    QueryRiskLevel::Mutating,
                    "INSERT",
                ),
                (
                    "INSERT INTO t SET a = 1",
                    QueryRiskLevel::Mutating,
                    "INSERT",
                ),
                (
                    "UPDATE t SET a = 1 WHERE id = 1",
                    QueryRiskLevel::Mutating,
                    "UPDATE",
                ),
                (
                    "DELETE FROM t WHERE id = 1",
                    QueryRiskLevel::Mutating,
                    "DELETE",
                ),
                (
                    "ALTER TABLE t ADD COLUMN b INT",
                    QueryRiskLevel::Mutating,
                    "ALTER",
                ),
                ("CREATE TABLE t (a INT)", QueryRiskLevel::Mutating, "CREATE"),
                ("CALL p()", QueryRiskLevel::Mutating, "CALL"),
                ("SET @v = 1", QueryRiskLevel::Mutating, "SET"),
                ("SET NAMES utf8mb4", QueryRiskLevel::Mutating, "SET"),
                ("USE shop", QueryRiskLevel::Mutating, "USE"),
                (
                    "LOCK TABLES t READ",
                    QueryRiskLevel::Mutating,
                    "LOCK TABLES",
                ),
                ("UNLOCK TABLES", QueryRiskLevel::Mutating, "UNLOCK TABLES"),
                ("FLUSH TABLES", QueryRiskLevel::Mutating, "FLUSH"),
                ("RESET MASTER", QueryRiskLevel::Mutating, "RESET"),
                ("EXECUTE s", QueryRiskLevel::Mutating, "EXECUTE"),
                (
                    "DEALLOCATE PREPARE s",
                    QueryRiskLevel::Mutating,
                    "DEALLOCATE",
                ),
                ("SHOW PROCESSLIST", QueryRiskLevel::Mutating, "SHOW"),
                ("SHOW BINARY LOGS", QueryRiskLevel::Mutating, "SHOW"),
                (
                    "SHOW COLUMNS FROM t WHERE Field = sleep(1)",
                    QueryRiskLevel::Mutating,
                    "SHOW (UNVERIFIED)",
                ),
                // An `EXPLAIN` is ranked as the statement it explains.
                ("EXPLAIN SELECT 1", QueryRiskLevel::SafeRead, "SELECT"),
                ("DESCRIBE t", QueryRiskLevel::SafeRead, "SHOW"),
                ("SHOW TABLES", QueryRiskLevel::SafeRead, "SHOW"),
                ("SHOW CREATE TABLE t", QueryRiskLevel::SafeRead, "SHOW"),
            ] {
                let classified = classify_query(driver, sql, local);
                assert_eq!(classified.risk, risk, "{sql}: {:?}", classified.hazards);
                assert_eq!(classified.verb, verb, "{sql}");
            }

            // What a readonly call may not run is never a safe read.
            for sql in refused_calls() {
                let classified = classify_query(driver, &sql, local);
                assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
                // Named as a call the walker could not vouch for, or as a clause (a hint
                // here) that a readonly query may not carry.
                assert!(
                    classified.hazards.iter().any(|h| matches!(
                        h.code.as_str(),
                        "unverified_read" | "mutating_query_clause"
                    )),
                    "{sql}: {:?}",
                    classified.hazards
                );
            }
            // A statement that refuses to say what it does is no safe read either.
            for sql in [
                "SELECT * FROM t INTO OUTFILE '/tmp/out.csv'",
                "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE t",
                "HANDLER t OPEN",
                "SELECT 'a\\' OR 1 = 1",
            ] {
                let classified = classify_query(driver, sql, local);
                assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
            }
            // The last `SELECT` in the batch sets the verb, the worst statement the risk.
            let classified = classify_query(driver, "SELECT 1; DELETE FROM t", local);
            assert_eq!(classified.risk, QueryRiskLevel::Destructive);
            assert_eq!(classified.verb, "DELETE");
        }
    }

    #[test]
    fn mysql_browse_query_is_built_with_backtick_names_and_verified() {
        for driver in [DriverKind::Mysql, DriverKind::MariaDb] {
            let built =
                build_sql_browse_query_for_driver(driver, &request("shop", "orders"), &READONLY)
                    .unwrap();
            assert_eq!(
                built.sql,
                "SELECT * FROM `shop`.`orders` LIMIT 101 OFFSET 0"
            );
            assert!(!built.has_user_limit);

            // A crafted name stays one identifier, with any embedded backtick doubled.
            let mut crafted = request("shop`.orders", "`t`; DROP TABLE x");
            crafted.order_by = Some("id DESC".to_string());
            crafted.limit = 10;
            crafted.offset = 20;
            let built = build_sql_browse_query_for_driver(driver, &crafted, &READONLY).unwrap();
            assert_eq!(
                built.sql,
                "SELECT * FROM `shop``.orders`.```t``; DROP TABLE x` ORDER BY id DESC LIMIT 11 OFFSET 20"
            );

            let mut filtered = request("shop", "orders");
            filtered.filter = Some("WHERE status = 'it''s' AND id > 5".to_string());
            let built = build_sql_browse_query_for_driver(driver, &filtered, &READONLY).unwrap();
            assert_eq!(
                built.sql,
                "SELECT * FROM `shop`.`orders` WHERE status = 'it''s' AND id > 5 LIMIT 101 OFFSET 0"
            );

            // The policy's row cap bounds the browse.
            let mut large = request("shop", "orders");
            large.limit = 10_000;
            assert!(
                build_sql_browse_query_for_driver(driver, &large, &READONLY)
                    .unwrap()
                    .sql
                    .ends_with("LIMIT 101 OFFSET 0")
            );

            for (filter, order_by) in [
                (Some("1 = 1; DROP TABLE t"), None),
                (Some("1 = 1 #"), None),
                (Some("1 = 1 -- "), None),
                (Some("id IN (SELECT load_file('/x'))"), None),
                (Some("id = SLEEP(1)"), None),
                (Some("id = '\\nb'"), None),
                (None, Some("id; TRUNCATE TABLE t")),
                (None, Some("id #")),
            ] {
                let mut crafted = request("shop", "orders");
                crafted.filter = filter.map(ToString::to_string);
                crafted.order_by = order_by.map(ToString::to_string);
                assert!(
                    build_sql_browse_query_for_driver(driver, &crafted, &READONLY).is_err(),
                    "{filter:?} {order_by:?}"
                );
            }

            // A filter is vetted as a fragment, with the MySQL grammar.
            assert_eq!(
                validate_sql_where_clause_for_driver(driver, "WHERE status = 'active'").unwrap(),
                "status = 'active'"
            );
            assert_eq!(
                validate_sql_where_clause_for_driver(driver, "AND `id` = 1").unwrap(),
                "`id` = 1"
            );
            for refused in [
                "status = 'a'); DROP TABLE t",
                "1 = 1 #",
                "1 = 1 --",
                "id IN (SELECT sleep(1))",
                "id = GET_LOCK('x', 1)",
                "id = '\\nb'",
            ] {
                assert!(
                    validate_sql_where_clause_for_driver(driver, refused).is_err(),
                    "{refused}"
                );
            }
        }
    }

    #[test]
    fn the_mysql_rules_leave_the_other_dialects_as_they_were() {
        // A `#` is no comment for PostgreSQL, SQLite, or ClickHouse, and `--1` is one.
        for driver in [
            DriverKind::Postgres,
            DriverKind::Sqlite,
            DriverKind::ClickHouse,
        ] {
            let chain = format!("SELECT 1 {}", "--1 --1".repeat(40));
            let sql = run(driver, &chain, &READONLY);
            assert!(sql.is_ok(), "{driver}: {sql:?}");
            assert!(
                run(driver, "SELECT `a` FROM t", &READONLY).is_err()
                    == (driver == DriverKind::Postgres)
            );
        }
        // Browse queries of the other dialects still quote names with double quotes.
        let built = build_sql_browse_query_for_driver(
            DriverKind::ClickHouse,
            &request("db", "t"),
            &READONLY,
        )
        .unwrap();
        assert_eq!(built.sql, "SELECT * FROM \"db\".\"t\" LIMIT 101 OFFSET 0");
        // A SHOW of PostgreSQL's grammar is as readable as before, filter or not.
        assert!(run(DriverKind::Postgres, "SHOW ALL", &READONLY).is_ok());
        assert_eq!(
            classify_query(DriverKind::ClickHouse, "SHOW TABLES", EnvironmentTag::Local).verb,
            "SHOW"
        );
    }

    #[test]
    fn duckdb_brace_and_lambda_nesting_are_bounded_before_parse() {
        let deep_braces = format!("SELECT {}1{}", "{a: ".repeat(80), "}".repeat(80));
        assert!(check_sql_input_limits_for_driver(DriverKind::DuckDb, &deep_braces).is_err());

        let deep_lambdas = format!("SELECT list_transform(x, {})", "lambda y: ".repeat(300));
        assert!(check_sql_input_limits_for_driver(DriverKind::DuckDb, &deep_lambdas).is_err());
    }

    #[test]
    fn duckdb_blocks_host_access_and_extension_statements_under_every_policy() {
        let rw = ExecutionPolicy {
            readonly: false,
            max_rows: 100,
            timeout_ms: 5000,
        };
        for sql in [
            "INSTALL httpfs",
            "LOAD httpfs",
            "ATTACH '/tmp/other.db' AS other",
            "DETACH other",
            "COPY (SELECT 1) TO '/tmp/out.csv'",
            "SET enable_external_access = true",
            "SET allow_unsigned_extensions = true",
        ] {
            assert!(
                validate_sql_statements_for_driver(DriverKind::DuckDb, sql, &READONLY).is_err(),
                "readonly should reject: {sql}"
            );
            assert!(
                validate_sql_statements_for_driver(DriverKind::DuckDb, sql, &rw).is_err(),
                "read-write should reject: {sql}"
            );
        }
        assert!(
            validate_sql_statements_for_driver(
                DriverKind::DuckDb,
                "SELECT 1 + 2",
                &READONLY
            )
            .is_ok()
        );
    }

    #[test]
    fn clickhouse_enforces_local_engine_allow_list_and_blocks_external_sources() {
        let rw = ExecutionPolicy {
            readonly: false,
            max_rows: 100,
            timeout_ms: 5000,
        };
        for sql in [
            "CREATE TABLE x (a String) ENGINE = Executable SETTINGS command = 'id'",
            "CREATE TABLE x (a String) ENGINE = Kafka('b', 't', 'g', 'JSONEachRow')",
            "CREATE TABLE x (a String) ENGINE = URL('http://example.com', 'CSV')",
            "INSERT INTO t SELECT * FROM s3('http://example.com/a.parquet')",
            "SELECT 1 INTO OUTFILE '/tmp/x'",
        ] {
            assert!(
                validate_sql_statements_for_driver(DriverKind::ClickHouse, sql, &rw).is_err(),
                "clickhouse rw should reject: {sql}"
            );
        }
        assert!(
            validate_sql_statements_for_driver(
                DriverKind::ClickHouse,
                "CREATE TABLE t (id UInt64) ENGINE = MergeTree ORDER BY id",
                &rw
            )
            .is_ok()
        );
        assert!(
            validate_sql_statements_for_driver(
                DriverKind::ClickHouse,
                "CREATE TABLE m (id UInt64) ENGINE = Memory",
                &rw
            )
            .is_ok()
        );
    }

    #[test]
    fn ensure_sql_confined_to_database_blocks_cross_db_qualifiers() {
        // MySQL (exact match: Linux MySQL lower_case_table_names = 0 is case-sensitive)
        assert!(ensure_sql_confined_to_database("SELECT * FROM app.users", SqlDialect::Mysql, "app").is_ok());
        assert!(ensure_sql_confined_to_database("SELECT * FROM APP.users", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("SELECT * FROM other.users", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("USE other", SqlDialect::Mysql, "app").is_err());

        // ClickHouse (case-sensitive)
        assert!(ensure_sql_confined_to_database("SELECT * FROM app.events", SqlDialect::ClickHouse, "app").is_ok());
        assert!(ensure_sql_confined_to_database("SELECT * FROM other.events", SqlDialect::ClickHouse, "app").is_err());
        assert!(ensure_sql_confined_to_database("SELECT * FROM APP.events", SqlDialect::ClickHouse, "app").is_err());

        // Postgres (3-part catalog.schema.table)
        assert!(ensure_sql_confined_to_database("SELECT * FROM public.users", SqlDialect::Postgres, "app").is_ok());
        assert!(ensure_sql_confined_to_database("SELECT * FROM app.public.users", SqlDialect::Postgres, "app").is_ok());
        assert!(ensure_sql_confined_to_database("SELECT * FROM other.public.users", SqlDialect::Postgres, "app").is_err());

        // SQLite (main/temp only)
        assert!(ensure_sql_confined_to_database("SELECT * FROM main.users", SqlDialect::Sqlite, "app").is_ok());
        assert!(ensure_sql_confined_to_database("SELECT * FROM attached.users", SqlDialect::Sqlite, "app").is_err());

        // DuckDB (3-part catalog.schema.table)
        assert!(ensure_sql_confined_to_database("SELECT * FROM app.main.users", SqlDialect::DuckDb, "app").is_ok());
        assert!(ensure_sql_confined_to_database("SELECT * FROM other.main.users", SqlDialect::DuckDb, "app").is_err());

        // SHOW / DESCRIBE / EXPLAIN / JOIN ON / IN subquery / TABLE / RLIKE / data-modifying CTE
        assert!(ensure_sql_confined_to_database("SHOW TABLES", SqlDialect::Mysql, "app").is_ok());
        assert!(ensure_sql_confined_to_database("SHOW TABLES FROM app", SqlDialect::Mysql, "app").is_ok());
        assert!(ensure_sql_confined_to_database("SHOW TABLES FROM other_db", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("SHOW COLUMNS FROM other_db.secrets", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("SHOW CREATE TABLE other_db.secrets", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("DESCRIBE users", SqlDialect::Mysql, "app").is_ok());
        assert!(ensure_sql_confined_to_database("DESCRIBE app.users", SqlDialect::Mysql, "app").is_ok());
        assert!(ensure_sql_confined_to_database("DESCRIBE other_db.secrets", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("SELECT * FROM a JOIN b ON (SELECT 1 FROM other_db.secrets) = 1", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("EXPLAIN DELETE FROM other_db.secrets", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("SELECT * FROM a WHERE id IN (SELECT id FROM other_db.secrets)", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("TABLE other_db.secrets", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("SELECT 'a' RLIKE (SELECT x FROM other_db.secrets)", SqlDialect::Mysql, "app").is_err());
        assert!(ensure_sql_confined_to_database("WITH d AS (DELETE FROM other_db.t RETURNING *) SELECT * FROM d", SqlDialect::Mysql, "app").is_err());
    }

    #[test]
    fn run_12_write_policies_refuse_host_access_in_pg_mysql_and_duckdb() {
        let rw = ExecutionPolicy {
            readonly: false,
            max_rows: 100,
            timeout_ms: 5_000,
        };
        for sql in [
            "COPY t TO PROGRAM 'id'",
            "COPY t TO '/tmp/x.csv'",
            "COPY (SELECT 1) TO '/tmp/x.csv'",
        ] {
            assert!(
                validate_sql_statements_for_driver(DriverKind::Postgres, sql, &rw).is_err(),
                "Postgres write policy must refuse: {sql}"
            );
        }
        for sql in [
            "SELECT 1 INTO OUTFILE '/tmp/x'",
            "SELECT 1 INTO DUMPFILE '/tmp/x'",
        ] {
            assert!(
                validate_sql_statements_for_driver(DriverKind::Mysql, sql, &rw).is_err(),
                "MySQL write policy must refuse: {sql}"
            );
        }
        for sql in [
            "SELECT * FROM read_avro('x.avro')",
            "SELECT * FROM read_parquet_metadata('x.parquet')",
            "SELECT * FROM parquet_bloom_probe('x.parquet', 'a', 1)",
            "SELECT * FROM iceberg_metadata('x')",
            "SELECT * FROM postgres_query('host=127.0.0.1', 'SELECT 1')",
            "SELECT postgres_attach('host=127.0.0.1')",
            "SELECT sqlite_attach('/tmp/x.db')",
            "SELECT mysql_attach('host=127.0.0.1')",
            "SELECT * FROM duckdb_secrets()",
            "SELECT current_setting('access_mode')",
            "PRAGMA enable_external_access = true",
        ] {
            assert!(
                validate_sql_statements_for_driver(DriverKind::DuckDb, sql, &rw).is_err(),
                "DuckDB write policy must refuse: {sql}"
            );
        }
        // Run 13: ClickHouse quoted/bare engine bypass, PG dblink/FDW, SELECT named_window & ALTER RENAME.
        for sql in [
            r#"CREATE TABLE t (a String) ENGINE = "Distributed"(c, d, t)"#,
            "CREATE TABLE t (a String) ENGINE = `MaterializedPostgreSQL`('h', 'd', 't', 'u', 'p')",
            "CREATE TABLE t (a String) ENGINE Distributed(c, d, t)",
        ] {
            assert!(
                validate_sql_statements_for_driver(DriverKind::ClickHouse, sql, &rw).is_err(),
                "ClickHouse write policy must refuse: {sql}"
            );
        }
        assert!(
            validate_sql_statements_for_driver(
                DriverKind::ClickHouse,
                "CREATE TABLE m (id UInt64) ENGINE = Memory",
                &rw
            )
            .is_ok()
        );
        for sql in [
            "SELECT * FROM dblink('dbname=other', 'SELECT 1') AS t(x int)",
            "SELECT dblink_exec('dbname=other', 'DELETE FROM t')",
            "SELECT postgres_fdw_get_connections()",
            "SELECT pg_read_file('/etc/passwd')",
            "CREATE FOREIGN DATA WRAPPER evil",
        ] {
            assert!(
                validate_sql_statements_for_driver(DriverKind::Postgres, sql, &rw).is_err(),
                "Postgres write policy must refuse: {sql}"
            );
        }
        assert!(
            ensure_sql_confined_to_database(
                "SELECT a FROM app.t WINDOW w AS (PARTITION BY (SELECT count(*) FROM other_db.secrets))",
                SqlDialect::Mysql,
                "app"
            )
            .is_err()
        );
        assert!(
            ensure_sql_confined_to_database(
                "ALTER TABLE app.t RENAME TO other_db.t",
                SqlDialect::Mysql,
                "app"
            )
            .is_err()
        );
    }
}
