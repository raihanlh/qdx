//! cURL command import.
//!
//! Parses pasted `curl ...` shell commands (the common "copy as cURL" flow) into a
//! [`ApiRequestSpec`]. The tokenizer understands single quotes, double quotes, backslash
//! escapes, and `\`-terminated line continuations, so multi-line pastes from terminals,
//! browsers, and documentation sites parse cleanly.
//!
//! Recognized options: `-X/--request`, `-H/--header`, `-d/--data/--data-raw/
//! --data-binary/--data-ascii`, `--data-urlencode`, `-F/--form/--form-string`,
//! `-u/--user` (Basic auth), `-A/--user-agent`, `-b/--cookie`, `-k/--insecure`,
//! `-L/--location`, `-G/--get`, `-I/--head`, `--url`, and a few connection options
//! (`--max-time`, `--max-redirs`). Unknown options are skipped without failing the import.

use crate::error::{ApiError, Result};
use crate::model::{
    ApiRequestSpec, AuthConfig, BodySpec, HttpMethod, KeyValueRow, RawBodyLanguage, RequestSettings,
};

/// Returns `true` when `input` looks like a pasted `curl` command.
///
/// Tolerates a leading shell prompt (`$ curl ...`) and surrounding whitespace, so the UI
/// URL bar can offer "import as curl" on any paste that starts with `curl`.
#[must_use]
pub fn is_curl_command(input: &str) -> bool {
    let trimmed = input.trim();
    let trimmed = trimmed.strip_prefix('$').map_or(trimmed, str::trim_start);
    trimmed
        .split_whitespace()
        .next()
        .is_some_and(|first| first.eq_ignore_ascii_case("curl"))
}

/// Parses a `curl` command into an [`ApiRequestSpec`].
///
/// The method is inferred exactly like curl does it: an explicit `-X` always wins; a
/// `-G` keeps `GET` and moves `-d` payloads into the URL query; otherwise any body data
/// or `-F` form implies `POST`.
pub fn parse_curl(input: &str) -> Result<ApiRequestSpec> {
    let tokens = tokenize_shell(input);
    let mut args = tokens.into_iter().peekable();
    match args.next() {
        Some(program) if program.eq_ignore_ascii_case("curl") => {}
        other => {
            return Err(ApiError::Import(format!(
                "input is not a curl command (starts with '{}')",
                other.as_deref().unwrap_or("<empty>")
            )));
        }
    }

    let mut state = CurlState::default();
    let mut url_seen = false;

    while let Some(token) = args.next() {
        // `--option=value` form.
        let (opt, inline_value) = match token.strip_prefix("--") {
            Some(long) => match long.split_once('=') {
                Some((name, value)) => (format!("--{name}"), Some(value.to_string())),
                None => (token.clone(), None),
            },
            None => (token.clone(), None),
        };

        let take_value = |inline: Option<String>,
                          args: &mut std::iter::Peekable<std::vec::IntoIter<String>>|
         -> Option<String> {
            inline.or_else(|| args.next())
        };

        match opt.as_str() {
            "-X" | "--request" => {
                if let Some(method) = take_value(inline_value, &mut args) {
                    state.method = Some(HttpMethod::parse_lossy(&method));
                }
            }
            "-H" | "--header" => {
                if let Some(header) = take_value(inline_value, &mut args) {
                    state.push_header(&header);
                }
            }
            "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-ascii" => {
                if let Some(data) = take_value(inline_value, &mut args) {
                    state.push_data(&data);
                }
            }
            "--data-urlencode" => {
                if let Some(data) = take_value(inline_value, &mut args) {
                    state.urlencoded_hint = true;
                    state.push_data(&urlencode_component(&data));
                }
            }
            "-F" | "--form" => {
                if let Some(form) = take_value(inline_value, &mut args) {
                    state.push_form_row(&form, false);
                }
            }
            "--form-string" => {
                if let Some(form) = take_value(inline_value, &mut args) {
                    state.push_form_row(&form, true);
                }
            }
            "-u" | "--user" => {
                if let Some(user) = take_value(inline_value, &mut args) {
                    match user.split_once(':') {
                        Some((username, password)) => {
                            state.basic = Some((username.to_string(), password.to_string()));
                        }
                        None => state.basic = Some((user, String::new())),
                    }
                }
            }
            "-A" | "--user-agent" => {
                if let Some(agent) = take_value(inline_value, &mut args) {
                    state.push_header(&format!("User-Agent: {agent}"));
                }
            }
            "-b" | "--cookie" => {
                if let Some(cookie) = take_value(inline_value, &mut args) {
                    state.push_header(&format!("Cookie: {cookie}"));
                }
            }
            "-e" | "--referer" | "-o" | "--output" | "-x" | "--proxy" | "-T"
            | "--upload-file" | "--cert" | "--key" | "--cacert" | "--capath" | "--retry"
            | "--connect-timeout" | "--resolve" => {
                // Consumed for their value; not mapped onto the request spec.
                let _ = take_value(inline_value, &mut args);
            }
            "-m" | "--max-time" => {
                if let Some(secs) = take_value(inline_value, &mut args)
                    && let Ok(secs) = secs.trim().parse::<u64>()
                {
                    state.timeout_ms = Some(secs.saturating_mul(1_000));
                }
            }
            "--max-redirs" => {
                if let Some(count) = take_value(inline_value, &mut args)
                    && let Ok(count) = count.trim().parse::<usize>()
                {
                    state.max_redirects = Some(count);
                }
            }
            "--url" => {
                if let Some(url) = take_value(inline_value, &mut args)
                    && !url_seen
                {
                    state.url = Some(url);
                    url_seen = true;
                }
            }
            "-k" | "--insecure" => state.verify_tls = Some(false),
            "-L" | "--location" => state.follow_redirects = Some(true),
            "-G" | "--get" => state.force_get = true,
            "-I" | "--head" => state.head = true,
            "-r" | "--range" | "-D" | "--dump-header" | "-w" | "--write-out" => {
                let _ = take_value(inline_value, &mut args);
            }
            "--" => {}
            _ if token.starts_with('-') && token.len() > 1 && !token.starts_with("--") => {
                // Short-option cluster (e.g. `-sSLk`) or short option with attached value
                // (e.g. `-H"X: 1"`, `-d'{}'`, `-XPOST`).
                let chars: Vec<char> = token[1..].chars().collect();
                let mut index = 0;
                while index < chars.len() {
                    let flag = chars[index];
                    match flag {
                        'k' => state.verify_tls = Some(false),
                        'L' => state.follow_redirects = Some(true),
                        'G' => state.force_get = true,
                        'I' => state.head = true,
                        'X' | 'H' | 'd' | 'A' | 'b' | 'F' | 'u' => {
                            // Value = remainder of this token, else the next token.
                            let rest: String = chars[index + 1..].iter().collect();
                            let value = if rest.is_empty() {
                                args.next()
                            } else {
                                Some(rest)
                            };
                            if let Some(value) = value {
                                match flag {
                                    'X' => state.method = Some(HttpMethod::parse_lossy(&value)),
                                    'H' => state.push_header(&value),
                                    'd' | 'A' | 'b' => {
                                        if flag == 'd' {
                                            state.push_data(&value);
                                        } else if flag == 'A' {
                                            state.push_header(&format!("User-Agent: {value}"));
                                        } else {
                                            state.push_header(&format!("Cookie: {value}"));
                                        }
                                    }
                                    'F' => state.push_form_row(&value, false),
                                    'u' => match value.split_once(':') {
                                        Some((username, password)) => {
                                            state.basic =
                                                Some((username.to_string(), password.to_string()));
                                        }
                                        None => state.basic = Some((value, String::new())),
                                    },
                                    _ => unreachable!("flag handled above"),
                                }
                            }
                            index = chars.len();
                            continue;
                        }
                        // Silent/verbose/progress and misc no-op flags.
                        'v' | 's' | 'S' | 'i' | 'f' | 'q' | '#' | '0'..='9' => {}
                        _ => {
                            // Unknown short flag: skip the whole cluster conservatively.
                            index = chars.len();
                            continue;
                        }
                    }
                    index += 1;
                }
            }
            _ => {
                // Bare positional argument: the URL.
                if !url_seen {
                    state.url = Some(token);
                    url_seen = true;
                }
            }
        }
    }

    state.finish()
}

// ---------------------------------------------------------------------------
// Shell tokenization
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Quoting {
    None,
    Single,
    Double,
}

/// Splits a shell command line into argv-style tokens, honoring single and double
/// quotes, backslash escapes, and `\`+newline line continuations.
fn tokenize_shell(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoting = Quoting::None;
    let mut has_token = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match quoting {
            Quoting::None => match c {
                '\'' => {
                    quoting = Quoting::Single;
                    has_token = true;
                }
                '"' => {
                    quoting = Quoting::Double;
                    has_token = true;
                }
                '\\' => match chars.next() {
                    Some('\n') => {} // line continuation
                    Some(escaped) => {
                        current.push(escaped);
                        has_token = true;
                    }
                    None => {}
                },
                c if c.is_whitespace() => {
                    if has_token {
                        tokens.push(std::mem::take(&mut current));
                        has_token = false;
                    }
                }
                c => {
                    current.push(c);
                    has_token = true;
                }
            },
            Quoting::Single => match c {
                '\'' => quoting = Quoting::None,
                c => current.push(c),
            },
            Quoting::Double => match c {
                '"' => quoting = Quoting::None,
                '\\' => match chars.next() {
                    Some(escaped @ ('\\' | '"' | '$' | '`')) => current.push(escaped),
                    Some('\n') => {} // backslash-newline inside double quotes: continuation
                    Some(escaped) => {
                        current.push('\\');
                        current.push(escaped);
                    }
                    None => current.push('\\'),
                },
                c => current.push(c),
            },
        }
    }
    if has_token {
        tokens.push(current);
    }
    tokens
}

// ---------------------------------------------------------------------------
// Parser state
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CurlState {
    url: Option<String>,
    method: Option<HttpMethod>,
    headers: Vec<KeyValueRow>,
    data_parts: Vec<String>,
    form_rows: Vec<KeyValueRow>,
    urlencoded_hint: bool,
    content_type: Option<String>,
    basic: Option<(String, String)>,
    /// Semantic default mirrors curl: TLS verification is ON unless `-k` is given.
    verify_tls: Option<bool>,
    /// Semantic default mirrors curl: redirects are followed unless disabled.
    follow_redirects: Option<bool>,
    force_get: bool,
    head: bool,
    timeout_ms: Option<u64>,
    max_redirects: Option<usize>,
    notes: Vec<String>,
}

impl CurlState {
    fn push_header(&mut self, raw: &str) {
        let Some((key, value)) = raw.split_once(':') else {
            self.notes
                .push(format!("skipped header without ':' separator: {raw:?}"));
            return;
        };
        let key = key.trim().to_string();
        if key.is_empty() {
            return;
        }
        if key.eq_ignore_ascii_case("content-type") {
            self.content_type = Some(value.trim().to_string());
        }
        self.headers.push(KeyValueRow::new(key, value.trim()));
    }

    fn push_data(&mut self, data: &str) {
        if data.starts_with('@') {
            self.notes.push(format!(
                "body references a local file '{data}'; the literal reference was kept (qdx cannot read local files from a curl import)"
            ));
        }
        self.data_parts.push(data.to_string());
    }

    fn push_form_row(&mut self, raw: &str, is_string_form: bool) {
        let Some((key, value)) = raw.split_once('=') else {
            self.notes
                .push(format!("skipped -F value without '=' separator: {raw:?}"));
            return;
        };
        let mut row = KeyValueRow::new(key.trim(), value);
        if !is_string_form {
            let mut raw_value = std::mem::take(&mut row.value);
            if raw_value.starts_with('@') {
                row.value = raw_value.split_off(1); // strips the '@' prefix
                // `;type=mime` and `;filename=name` suffixes after the file path.
                let current = row.value.clone();
                if let Some((path, options)) = current.split_once(';') {
                    row.value = path.to_string();
                    for option in options.split(';') {
                        let option = option.trim();
                        if let Some(mime) = option.strip_prefix("type=") {
                            row.content_type = Some(mime.to_string());
                        } else if option.starts_with("filename=") {
                            // Filename override is folded into the path value.
                        }
                    }
                }
                row.is_file = true;
            } else {
                row.value = raw_value;
            }
        }
        self.form_rows.push(row);
    }

    /// Assembles the final [`ApiRequestSpec`] from the accumulated state.
    fn finish(mut self) -> Result<ApiRequestSpec> {
        let mut url = self.url.take().unwrap_or_default();
        if url.is_empty() {
            return Err(ApiError::Import("curl command has no URL".into()));
        }
        if !url.contains("://") {
            self.notes.push(
                "URL had no scheme; https:// was assumed".to_string(),
            );
            url = format!("https://{url}");
        }

        let data_joined = self.data_parts.join("&");

        // `-G` moves body data into the URL query string.
        let force_get = self.force_get;
        if force_get && !data_joined.is_empty() {
            let separator = if url.contains('?') { '&' } else { '?' };
            url.push(separator);
            url.push_str(&data_joined);
        }
        // With `-G` the payload travels in the URL, so no body is sent.
        let effective_data = if force_get {
            String::new()
        } else {
            data_joined.clone()
        };

        // Method resolution, mirroring curl: explicit `-X` wins; `-I` forces HEAD;
        // any body data or form implies POST; otherwise GET.
        let has_payload = !effective_data.is_empty() || !self.form_rows.is_empty();
        let method = self
            .method
            .or({
                if self.head {
                    Some(HttpMethod::Head)
                } else if has_payload && !self.force_get {
                    Some(HttpMethod::Post)
                } else {
                    None
                }
            })
            .unwrap_or(HttpMethod::Get);

        // Body selection: `-F` forms win; otherwise the joined `-d` payload.
        let body = if !self.form_rows.is_empty() {
            BodySpec::MultipartFormData {
                items: self.form_rows,
            }
        } else if effective_data.is_empty() {
            BodySpec::None
        } else {
            let content_type = self
                .content_type
                .as_deref()
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            let trimmed = effective_data.trim_start();
            let looks_json = trimmed.starts_with('{') || trimmed.starts_with('[');
            if content_type.contains("json") || looks_json {
                BodySpec::Raw {
                    content: effective_data,
                    language: RawBodyLanguage::Json,
                }
            } else if content_type.contains("xml") {
                BodySpec::Raw {
                    content: effective_data,
                    language: RawBodyLanguage::Xml,
                }
            } else if content_type.contains("html") {
                BodySpec::Raw {
                    content: effective_data,
                    language: RawBodyLanguage::Html,
                }
            } else if content_type.contains("javascript") {
                BodySpec::Raw {
                    content: effective_data,
                    language: RawBodyLanguage::Javascript,
                }
            } else if content_type.contains("x-www-form-urlencoded")
                || self.urlencoded_hint
                || (self.content_type.is_none() && looks_like_form_pairs(&effective_data))
            {
                BodySpec::FormUrlEncoded {
                    items: parse_form_pairs(&effective_data),
                }
            } else {
                BodySpec::Raw {
                    content: effective_data,
                    language: RawBodyLanguage::Text,
                }
            }
        };

        let name = derive_request_name(&url);

        let notes = self.notes;

        Ok(ApiRequestSpec {
            name,
            url,
            method,
            params: Vec::new(),
            headers: self.headers,
            auth: match self.basic {
                Some((username, password)) => AuthConfig::Basic {
                    username,
                    password,
                    vault_ref: None,
                },
                None => AuthConfig::Inherit,
            },
            body,
            settings: RequestSettings {
                verify_tls: self.verify_tls.unwrap_or(true),
                follow_redirects: self.follow_redirects.unwrap_or(true),
                max_redirects: self.max_redirects.unwrap_or(10),
                timeout_ms: self.timeout_ms.unwrap_or(30_000),
                ..RequestSettings::default()
            },
            description: if notes.is_empty() {
                None
            } else {
                Some(notes.join("\n"))
            },
            ..ApiRequestSpec::default()
        })
    }
}

/// Returns `true` when `data` looks like `key=value&key2=value2` form pairs.
fn looks_like_form_pairs(data: &str) -> bool {
    if !data.contains('=') || data.contains('{') || data.contains('[') {
        return false;
    }
    data.split('&')
        .all(|pair| !pair.is_empty() && pair.contains('='))
}

/// Splits `a=1&b=2` into form rows, percent-decoding values leniently.
fn parse_form_pairs(data: &str) -> Vec<KeyValueRow> {
    data.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((key, value)) => {
                KeyValueRow::new(decode_component(key), decode_component(value))
            }
            None => KeyValueRow::new(decode_component(pair), String::new()),
        })
        .collect()
}

/// Percent-encodes one `--data-urlencode` component (`name=content` or plain content).
fn urlencode_component(raw: &str) -> String {
    use percent_encoding::utf8_percent_encode;

    const FORM_SET: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
        .add(b' ')
        .add(b'"')
        .add(b'#')
        .add(b'%')
        .add(b'&')
        .add(b'+')
        .add(b',')
        .add(b'/')
        .add(b':')
        .add(b';')
        .add(b'<')
        .add(b'=')
        .add(b'>')
        .add(b'?')
        .add(b'@')
        .add(b'[')
        .add(b'\\')
        .add(b']')
        .add(b'^')
        .add(b'{')
        .add(b'|')
        .add(b'}');

    match raw.split_once('=') {
        Some((name, content)) if !name.is_empty() => {
            format!("{name}={}", utf8_percent_encode(content, FORM_SET))
        }
        _ => utf8_percent_encode(raw, FORM_SET).to_string(),
    }
}

/// Lenient percent-decoding used when importing urlencoded bodies: invalid escapes and
/// non-UTF-8 results are kept verbatim.
fn decode_component(raw: &str) -> String {
    percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map(|decoded| decoded.into_owned())
        .unwrap_or_else(|_| raw.to_string())
}

/// Derives a human request name from the URL (host + path), falling back to the URL.
fn derive_request_name(url: &str) -> String {
    let candidate = if let Some(rest) = url.split("://").nth(1) {
        rest.split(['?', '#']).next().unwrap_or(rest).to_string()
    } else {
        url.split(['?', '#']).next().unwrap_or(url).to_string()
    };
    let trimmed = candidate.trim_end_matches('/');
    if trimmed.is_empty() {
        url.to_string()
    } else {
        trimmed.to_string()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_curl_command_detects_pastewith_prompt_and_rejects_others() {
        assert!(is_curl_command("curl https://example.com"));
        assert!(is_curl_command("  curl -X POST https://example.com"));
        assert!(is_curl_command("$ curl https://example.com"));
        assert!(is_curl_command("curl -G 'https://x' \\\n  -d a=1"));
        assert!(!is_curl_command("wget https://example.com"));
        assert!(!is_curl_command("cu rl https://example.com"));
        assert!(!is_curl_command(""));
        assert!(!is_curl_command("https://example.com"));
    }

    #[test]
    fn parses_multiline_command_with_headers_user_insecure_and_get_flag() {
        let spec = parse_curl(
            "curl -G 'https://api.example.com/v1/users' \\\n  -H 'Authorization: Bearer abc123' \
           \\\n  -H 'X-Trace: t-1' \\\n  -u 'admin:s3cret' \\\n  -k \\\n  -d 'q=charts&limit=5'",
        )
        .unwrap();

        // `-G` keeps GET and appends the -d payload to the URL query.
        assert_eq!(spec.method, HttpMethod::Get);
        assert!(
            spec.url.starts_with("https://api.example.com/v1/users?"),
            "url: {}",
            spec.url
        );
        assert!(spec.url.contains("q=charts"), "url: {}", spec.url);
        assert!(spec.url.contains("limit=5"), "url: {}", spec.url);
        assert_eq!(spec.headers.len(), 2);
        assert_eq!(spec.headers[0].key, "Authorization");
        assert_eq!(spec.headers[0].value, "Bearer abc123");
        assert_eq!(spec.headers[1].key, "X-Trace");
        assert!(matches!(&spec.auth, AuthConfig::Basic { username, password, .. } if username == "admin" && password == "s3cret"));
        assert!(!spec.settings.verify_tls);
        assert!(matches!(spec.body, BodySpec::None | BodySpec::Raw { .. }));
    }

    #[test]
    fn infers_post_with_json_body_without_explicit_method() {
        let spec = parse_curl(
            "curl https://api.example.com/v1/pets \\\n  -H 'Content-Type: application/json' \
           \\\n  --data-raw '{\"name\":\"Rex\",\"tags\":[\"dog\"]}'",
        )
        .unwrap();

        assert_eq!(spec.method, HttpMethod::Post);
        match spec.body {
            BodySpec::Raw { content, language } => {
                assert_eq!(content, "{\"name\":\"Rex\",\"tags\":[\"dog\"]}");
                assert_eq!(language, RawBodyLanguage::Json);
            }
            other => panic!("expected raw JSON body, got {other:?}"),
        }
        assert!(spec.settings.verify_tls);
    }

    #[test]
    fn detects_json_language_from_body_shape_even_without_content_type() {
        let spec = parse_curl("curl -X PUT https://api.example.com/x -d '[1, 2]'").unwrap();
        assert_eq!(spec.method, HttpMethod::Put);
        assert!(matches!(
            spec.body,
            BodySpec::Raw {
                language: RawBodyLanguage::Json,
                ..
            }
        ));
    }

    #[test]
    fn parses_urlencoded_data_into_form_rows() {
        let spec = parse_curl("curl https://api.example.com/login -d 'user=a b&pw=1%2B2'").unwrap();
        assert_eq!(spec.method, HttpMethod::Post);
        match spec.body {
            BodySpec::FormUrlEncoded { items } => {
                assert_eq!(items.len(), 2);
                assert_eq!(items[0].key, "user");
                assert_eq!(items[0].value, "a b");
                assert_eq!(items[1].value, "1+2");
            }
            other => panic!("expected form body, got {other:?}"),
        }
    }

    #[test]
    fn parses_explicit_post_xml_and_form_flags() {
        let spec = parse_curl(
            "curl -X POST 'https://api.example.com/upload' \
           -H 'Content-Type: text/xml' --data-binary '<a/>' \
           -F 'note=hello' -F 'file=@/tmp/a.png;type=image/png'",
        )
        .unwrap();

        assert_eq!(spec.method, HttpMethod::Post);
        assert!(matches!(spec.body, BodySpec::MultipartFormData { .. }));
        let BodySpec::MultipartFormData { items } = spec.body else {
            unreachable!()
        };
        assert_eq!(items[0].key, "note");
        assert_eq!(items[0].value, "hello");
        assert!(!items[0].is_file);
        assert_eq!(items[1].key, "file");
        assert_eq!(items[1].value, "/tmp/a.png");
        assert!(items[1].is_file);
        assert_eq!(items[1].content_type.as_deref(), Some("image/png"));
    }

    #[test]
    fn handles_equals_syntax_head_and_max_time() {
        let spec = parse_curl(
            "curl --request=HEAD --max-time=12 --max-redirs=3 --url=https://api.example.com/ping",
        )
        .unwrap();
        assert_eq!(spec.method, HttpMethod::Head);
        assert_eq!(spec.url, "https://api.example.com/ping");
        assert_eq!(spec.settings.timeout_ms, 12_000);
        assert_eq!(spec.settings.max_redirects, 3);
    }

    #[test]
    fn prefixes_https_to_scheme_less_urls_and_names_from_host_path() {
        let spec = parse_curl("curl api.example.com/v1/orders/").unwrap();
        assert_eq!(spec.url, "https://api.example.com/v1/orders/");
        assert_eq!(spec.name, "api.example.com/v1/orders");
    }

    #[test]
    fn tokenizer_understands_quotes_escapes_and_continuations() {
        let tokens =
            tokenize_shell("curl 'https://a.b/x?y=1' \\\n  -d \"it\\\"s {ok}\" --data 'plain text'");
        assert_eq!(tokens.len(), 6);
        assert_eq!(tokens[1], "https://a.b/x?y=1");
        assert_eq!(tokens[3], "it\"s {ok}");
        assert_eq!(tokens[5], "plain text");
    }

    #[test]
    fn rejects_non_curl_input() {
        assert!(parse_curl("wget https://example.com").is_err());
        assert!(parse_curl("").is_err());
    }
}
