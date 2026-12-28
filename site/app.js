// qdx landing page interactions (zero dependencies, zero build step)

const REDUCED_MOTION = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/* --------------------------------------------------------------------------
   1. Floating Header Scroll State & Active Section Highlight
   -------------------------------------------------------------------------- */
const header = document.getElementById("site-header");
const navLinks = Array.from(document.querySelectorAll(".nav-link"));
const trackedSections = navLinks
  .map((link) => {
    const id = link.getAttribute("href")?.replace("#", "");
    return id ? { link, el: document.getElementById(id) } : null;
  })
  .filter((item) => item && item.el);
let scrollTick = false;

function updateActiveNav() {
  if (trackedSections.length === 0) return;
  const line = window.innerHeight * 0.35;
  let active = null;

  for (const item of trackedSections) {
    const rect = item.el.getBoundingClientRect();
    if (rect.top <= line && rect.bottom > line) {
      active = item;
      break;
    }
  }

  navLinks.forEach((link) => link.classList.toggle("is-active", active?.link === link));
}

function updateHeaderState() {
  if (!header) return;
  header.classList.toggle("is-scrolled", window.scrollY > 24);
  updateActiveNav();
}

window.addEventListener(
  "scroll",
  () => {
    if (scrollTick) return;
    scrollTick = true;
    window.requestAnimationFrame(() => {
      updateHeaderState();
      updateTaglineReveal();
      scrollTick = false;
    });
  },
  { passive: true }
);
updateHeaderState();

/* --------------------------------------------------------------------------
   2. Mobile Drawer Navigation
   -------------------------------------------------------------------------- */
const menuToggle = document.getElementById("menu-toggle");
const mobileMenu = document.getElementById("mobile-menu");

function setMenuOpen(open) {
  if (!menuToggle || !mobileMenu) return;
  menuToggle.setAttribute("aria-expanded", String(open));
  menuToggle.setAttribute("aria-label", open ? "Close menu" : "Open menu");
  mobileMenu.classList.toggle("is-open", open);
  mobileMenu.setAttribute("aria-hidden", String(!open));
  document.body.style.overflow = open ? "hidden" : "";
}

if (menuToggle && mobileMenu) {
  menuToggle.addEventListener("click", () => {
    const isOpen = menuToggle.getAttribute("aria-expanded") === "true";
    setMenuOpen(!isOpen);
  });

  mobileMenu.querySelectorAll("a").forEach((link) => {
    link.addEventListener("click", () => setMenuOpen(false));
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menuToggle.getAttribute("aria-expanded") === "true") {
      setMenuOpen(false);
      menuToggle.focus();
    }
  });
}

/* --------------------------------------------------------------------------
   3. Segmented Control Sliding Indicator (transform only, no layout thrash)
   -------------------------------------------------------------------------- */
function positionSegmentedThumb(group) {
  const thumb = group.querySelector(".segmented-thumb");
  const active = group.querySelector('[aria-selected="true"]');
  if (!thumb || !active) return;

  const groupRect = group.getBoundingClientRect();
  const activeRect = active.getBoundingClientRect();
  const pad = 4;
  const x = activeRect.left - groupRect.left - pad;

  thumb.style.width = `${activeRect.width}px`;
  thumb.style.transform = `translateX(${x}px)`;
}

const segmentedGroups = Array.from(document.querySelectorAll("[data-segmented]"));
segmentedGroups.forEach((group) => {
  positionSegmentedThumb(group);
  window.addEventListener("resize", () => positionSegmentedThumb(group), { passive: true });
});

if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(() => {
    segmentedGroups.forEach(positionSegmentedThumb);
  });
}

/* --------------------------------------------------------------------------
   4. Hero Install / Agent Switcher
   -------------------------------------------------------------------------- */
const installContent = {
  terminal: {
    cmd: "git clone https://github.com/raihanlh/qdx.git && cd qdx && cargo build --release",
    note: 'MIT licensed, Rust 1.98, version 0.1.0 from source. No account or license key required.',
  },
  agent: {
    cmd: "Read https://qdx.raihanlh.dev/llms.txt and set up qdx over keyless stdio MCP.",
    note: 'Paste into Claude Code, Cursor, or Codex. Guide stays synced at <a href="llms.txt">llms.txt</a>.',
  },
};

const installCmdEl = document.getElementById("install-command");
const installNoteEl = document.getElementById("install-note");
const installTabs = Array.from(document.querySelectorAll("[data-install-tab]"));

installTabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    const key = tab.getAttribute("data-install-tab");
    const entry = installContent[key];
    if (!entry || !installCmdEl || !installNoteEl) return;

    installTabs.forEach((item) => item.setAttribute("aria-selected", String(item === tab)));
    positionSegmentedThumb(tab.closest("[data-segmented]"));
    installCmdEl.textContent = entry.cmd;
    installNoteEl.innerHTML = entry.note;
  });
});

/* --------------------------------------------------------------------------
   5. Copy to Clipboard Helper (calm inline state + graceful error)
   -------------------------------------------------------------------------- */
document.addEventListener("click", async (event) => {
  const btn = event.target.closest("[data-copy-target]");
  if (!btn) return;

  const targetId = btn.getAttribute("data-copy-target");
  const target = document.getElementById(targetId);
  if (!target) return;

  const originalLabel = btn.dataset.originalLabel || btn.textContent;
  btn.dataset.originalLabel = originalLabel;

  try {
    await navigator.clipboard.writeText(target.textContent.trim());
    btn.textContent = "Copied";
  } catch {
    btn.textContent = "Copy failed";
  }

  window.clearTimeout(Number(btn.dataset.copyTimer || 0));
  btn.dataset.copyTimer = String(
    window.setTimeout(() => {
      btn.textContent = originalLabel;
    }, 1600)
  );
});

/* --------------------------------------------------------------------------
   6. On Demand Video Player (poster loaded first, video on click)
   -------------------------------------------------------------------------- */
const playBtn = document.getElementById("play-intro-btn");
const introVideo = document.getElementById("intro-video");

if (playBtn && introVideo) {
  playBtn.addEventListener("click", () => {
    playBtn.classList.add("is-hidden");
    introVideo.play().catch(() => {
      // If autoplay policy interrupts playback, native controls remain available.
    });
  });

  introVideo.addEventListener("play", () => {
    playBtn.classList.add("is-hidden");
  });
}

/* --------------------------------------------------------------------------
   7. Eight Engines Interactive Ledger
   -------------------------------------------------------------------------- */
const ENGINES = {
  postgres: {
    name: "PostgreSQL",
    crate: "qdx-pg",
    aliases: "postgres, postgresql, pg",
    explain: "EXPLAIN (FORMAT JSON), estimated or analyzed",
    guard: "Pooled connections, SET LOCAL statement timeout, cancel and evict on timeout, host file and FDW refusals.",
    cmd: "qdx connections add local-pg --driver postgres --uri-stdin",
  },
  mongodb: {
    name: "MongoDB",
    crate: "qdx-mongo",
    aliases: "mongo, mongodb",
    explain: "explain (queryPlanner or executionStats)",
    guard: "Server side maxTimeMS enforcement, recursive cross database guards on $out, $merge, $lookup, and $bulkWrite.",
    cmd: "qdx connections add local-mongo --driver mongo --uri-stdin",
  },
  redis: {
    name: "Redis",
    crate: "qdx-redis",
    aliases: "redis, valkey, dragonfly",
    explain: "Refused (InvalidInput)",
    guard: "STRLEN and MEMORY USAGE preflights, KEYS and DUMP refused, reply depth capped at 64, bounded SCAN counts.",
    cmd: "qdx connections add local-redis --driver redis --uri-stdin",
  },
  sqlite: {
    name: "SQLite",
    crate: "qdx-sqlite",
    aliases: "sqlite, sqlite3",
    explain: "EXPLAIN QUERY PLAN (analyze refused)",
    guard: "Bundled libsqlite3, SQLITE_LIMIT_ATTACHED set to 0, 64 MiB hard heap limit, ATTACH, DETACH, and VACUUM INTO refused.",
    cmd: 'qdx connections add scratch --driver sqlite --uri "sqlite://:memory:"',
  },
  clickhouse: {
    name: "ClickHouse",
    crate: "qdx-clickhouse",
    aliases: "clickhouse, ch",
    explain: "EXPLAIN json = 1 or EXPLAIN ANALYZE",
    guard: "Local engine allow list on bare tokens only, external dictionary sources and INFILE or OUTFILE refused.",
    cmd: "qdx connections add events --driver ch --uri-stdin",
  },
  mysql: {
    name: "MySQL",
    crate: "qdx-mysql",
    aliases: "mysql",
    explain: "EXPLAIN FORMAT=JSON or EXPLAIN ANALYZE",
    guard: "Rustls TLS (plaintext fallback only when server lacks SSL flag), INTO OUTFILE and DUMPFILE refused, bounded outline depth.",
    cmd: "qdx connections add shop-mysql --driver mysql --uri-stdin",
  },
  mariadb: {
    name: "MariaDB",
    crate: "qdx-mysql",
    aliases: "mariadb, maria",
    explain: "Tabular EXPLAIN and ANALYZE",
    guard: "Shares MySQL dialect hardening, executable comment scanning, case sensitive database confinement checks.",
    cmd: "qdx connections add shop-maria --driver mariadb --uri-stdin",
  },
  duckdb: {
    name: "DuckDB",
    crate: "qdx-duckdb",
    aliases: "duckdb, duck",
    explain: "EXPLAIN (FORMAT JSON), estimated or analyzed",
    guard: "Locked config with external access disabled, 256 MB memory limit, 2 threads, INSTALL, LOAD, ATTACH, and read_* refused.",
    cmd: 'qdx connections add analytics --driver duckdb --uri "duckdb:///abs/path/db.duckdb"',
  },
};

const engineTabs = Array.from(document.querySelectorAll("[data-engine]"));
const engineDetail = document.getElementById("engine-detail");
const engineName = document.getElementById("engine-name");
const engineCrate = document.getElementById("engine-crate");
const engineAliases = document.getElementById("engine-aliases");
const engineExplain = document.getElementById("engine-explain");
const engineGuard = document.getElementById("engine-guard");
const engineCmd = document.getElementById("engine-cmd");
let swapTimer = 0;

function selectEngine(key) {
  const info = ENGINES[key];
  if (!info || !engineDetail) return;

  engineTabs.forEach((tab) => {
    tab.setAttribute("aria-selected", String(tab.getAttribute("data-engine") === key));
  });

  window.clearTimeout(swapTimer);
  engineDetail.classList.add("is-swapping");
  swapTimer = window.setTimeout(() => {
    engineName.textContent = info.name;
    engineCrate.textContent = info.crate;
    engineAliases.textContent = info.aliases;
    engineExplain.textContent = info.explain;
    engineGuard.textContent = info.guard;
    engineCmd.textContent = info.cmd;
    engineDetail.classList.remove("is-swapping");
  }, REDUCED_MOTION ? 0 : 120);
}

engineTabs.forEach((tab, index) => {
  tab.addEventListener("click", () => selectEngine(tab.getAttribute("data-engine")));
  tab.addEventListener("keydown", (event) => {
    if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(event.key)) return;
    event.preventDefault();
    let next = index;
    if (event.key === "ArrowRight") next = (index + 1) % engineTabs.length;
    if (event.key === "ArrowLeft") next = (index - 1 + engineTabs.length) % engineTabs.length;
    if (event.key === "Home") next = 0;
    if (event.key === "End") next = engineTabs.length - 1;
    engineTabs[next].focus();
    selectEngine(engineTabs[next].getAttribute("data-engine"));
  });
});

/* --------------------------------------------------------------------------
   8. Signature: Interactive Policy Airlock (mirrors AGENTS.md invariants)
   -------------------------------------------------------------------------- */
const AIRLOCK_PRESETS = {
  postgres: [
    {
      label: "Safe SELECT",
      query: "SELECT id, email FROM users WHERE active = true LIMIT 25;",
    },
    {
      label: "Host file read",
      query: "SELECT pg_read_file('/etc/passwd');",
    },
    {
      label: "COPY command",
      query: "COPY users TO '/tmp/dump.csv' CSV HEADER;",
    },
    {
      label: "Dollar quote trap",
      query: "SELECT $a$b$hidden$a$b$;",
    },
  ],
  duckdb: [
    {
      label: "Safe aggregate",
      query: "SELECT region, count(*) AS total FROM orders GROUP BY region;",
    },
    {
      label: "read_parquet escape",
      query: "SELECT * FROM read_parquet('/etc/secret.parquet');",
    },
    {
      label: "INSTALL extension",
      query: "INSTALL httpfs; LOAD httpfs;",
    },
  ],
  clickhouse: [
    {
      label: "Safe Memory table",
      query: "CREATE TABLE scratch (id UInt64) ENGINE = Memory;",
    },
    {
      label: "Quoted engine",
      query: 'CREATE TABLE edge (id UInt64) ENGINE = "Distributed";',
    },
    {
      label: "INTO OUTFILE",
      query: "SELECT * FROM events LIMIT 10 INTO OUTFILE '/tmp/out.csv';",
    },
  ],
  mongodb: [
    {
      label: "Safe find",
      query: '{"find": "users", "filter": {"active": true}, "limit": 20}',
    },
    {
      label: "Cross database $out",
      query: '{"aggregate": "users", "pipeline": [{"$out": {"db": "other", "coll": "loot"}}]}',
    },
    {
      label: "Read only $bulkWrite",
      query: '{"bulkWrite": 1, "ops": []}',
    },
  ],
  redis: [
    {
      label: "Bounded SCAN",
      query: "SCAN 0 MATCH user:* COUNT 50",
    },
    {
      label: "KEYS blocked",
      query: "KEYS *",
    },
    {
      label: "CONFIG GET",
      query: "CONFIG GET requirepass",
    },
  ],
  sqlite: [
    {
      label: "Safe query",
      query: "SELECT id, title FROM notes ORDER BY id DESC LIMIT 20;",
    },
    {
      label: "ATTACH database",
      query: "ATTACH DATABASE '/tmp/other.db' AS other;",
    },
    {
      label: "VACUUM INTO",
      query: "VACUUM INTO '/tmp/copy.db';",
    },
  ],
};

function evaluatePolicy(engine, raw) {
  const text = raw.trim();
  const upper = text.toUpperCase();
  const stages = {
    lex: { status: "pass", text: "Passed" },
    ast: { status: "pass", text: "Passed" },
    host: { status: "pass", text: "Passed" },
    scope: { status: "pass", text: "Passed" },
  };

  const fail = (stage, label, title, body, ref) => {
    stages[stage] = { status: "block", text: label };
    const order = ["lex", "ast", "host", "scope"];
    const idx = order.indexOf(stage);
    for (let i = idx + 1; i < order.length; i += 1) {
      stages[order[i]] = { status: "idle", text: "Skipped" };
    }
    return { allowed: false, stages, title, body, ref };
  };

  if (text.length > 64000) {
    return fail(
      "lex",
      "Oversized",
      "Blocked before parsing",
      "Input exceeds the pre parse byte cap enforced before invoking the SQL or JSON parser.",
      "Rule: MAX_SQL_INPUT_BYTES / MAX_MONGO_INPUT_BYTES"
    );
  }

  if (engine === "postgres") {
    if (/\$[^$\s]*\$[^$\s]*\$/.test(text)) {
      return fail(
        "lex",
        "Bad tag",
        "Blocked by lexer differential guard",
        "Dollar quote tags containing $ can be lexed differently across parsers and fail closed before execution.",
        "Rule: reject invalid dollar quote tags containing $"
      );
    }
    if (/\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|GRANT|REVOKE)\b/i.test(text)) {
      return fail(
        "ast",
        "Write",
        "Blocked by read only policy",
        "Mutating statements are refused under read only profiles after AST inspection.",
        "Rule: read only policy enforcement on rendered SQL"
      );
    }
    if (/\bCOPY\b/i.test(text)) {
      return fail(
        "host",
        "COPY",
        "Blocked under every policy",
        "PostgreSQL COPY is refused on both read only and read write profiles to prevent server file access.",
        "Rule: ensure_statement_stays_home refuses COPY"
      );
    }
    if (/\b(pg_read_file|pg_read_binary_file|pg_stat_file|pg_ls_dir|lo_import|lo_export|dblink|pg_execute_server_program)\b/i.test(text)) {
      return fail(
        "host",
        "Host fn",
        "Blocked host file or network function",
        "Host file helpers, dblink, and foreign data wrapper helpers are blocked under every policy.",
        "Rule: PostgreSQL write policy host guards"
      );
    }
    if (/\bCREATE\s+FOREIGN\b|\bIMPORT\s+FOREIGN\s+SCHEMA\b/i.test(text)) {
      return fail(
        "host",
        "FDW DDL",
        "Blocked foreign data wrapper DDL",
        "Foreign servers, user mappings, and foreign tables cannot be created under qdx.",
        "Rule: PostgreSQL FDW DDL refusal"
      );
    }
    return {
      allowed: true,
      stages,
      title: "Allowed to execute",
      body: "Passed lexing bounds, read only AST inspection, host escape guards, and database confinement. Sent with SET LOCAL statement timeout and 1 MiB cell cap.",
      ref: "Driver: qdx-pg (re parsed rendered SQL executed)",
    };
  }

  if (engine === "duckdb") {
    if (/\b(INSTALL|LOAD|ATTACH|DETACH|COPY)\b/i.test(text) || /\bCREATE\s+SECRET\b/i.test(text)) {
      return fail(
        "host",
        "External",
        "Blocked under every policy",
        "INSTALL, LOAD, ATTACH, DETACH, COPY, and CREATE SECRET are refused on DuckDB regardless of profile mode.",
        "Rule: DuckDB external access refusal"
      );
    }
    if (/\b(read_csv|read_parquet|read_json|glob|current_setting|duckdb_secrets|[a-z0-9_]+_scan)\s*\(/i.test(text)) {
      return fail(
        "host",
        "Scan fn",
        "Blocked external reader function",
        "File and network scan functions are blocked even when external access is already locked down in DuckDB.",
        "Rule: enable_external_access = false and function block list"
      );
    }
    return {
      allowed: true,
      stages,
      title: "Allowed to execute",
      body: "Runs with locked configuration, external access disabled, 256 MB memory limit, and 2 threads.",
      ref: "Driver: qdx-duckdb",
    };
  }

  if (engine === "clickhouse") {
    if (/\bINTO\s+OUTFILE\b|\bFROM\s+INFILE\b/i.test(text)) {
      return fail(
        "host",
        "File I/O",
        "Blocked file redirection",
        "INTO OUTFILE and FROM INFILE are refused under every ClickHouse policy.",
        "Rule: ClickHouse file clause refusal"
      );
    }
    const engineMatch = text.match(/\bENGINE\s*=?\s*([^\s;(]+)/i);
    if (engineMatch) {
      const token = engineMatch[1];
      const allowedBare = /^(Memory|MergeTree|TinyLog|Log|StripeLog|Null|ReplacingMergeTree|SummingMergeTree|AggregatingMergeTree)$/i;
      if (/^["'`]/.test(token) || !allowedBare.test(token)) {
        return fail(
          "host",
          "Engine",
          "Blocked non allow listed engine",
          `Engine token ${token} is either quoted or outside CLICKHOUSE_ALLOWED_ENGINES. Only bare local engine names are allowed.`,
          "Rule: CLICKHOUSE_ALLOWED_ENGINES fail closed token check"
        );
      }
    }
    return {
      allowed: true,
      stages,
      title: "Allowed to execute",
      body: "Cleared local engine allow list and external function checks with database confinement active.",
      ref: "Driver: qdx-clickhouse",
    };
  }

  if (engine === "mongodb") {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      return fail(
        "lex",
        "Invalid JSON",
        "Blocked before execution",
        "Unparsable command JSON fails closed instead of defaulting to safe read.",
        "Rule: MongoDB command classifier fails closed"
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return fail(
        "ast",
        "Not object",
        "Blocked non object command",
        "MongoDB commands must parse to a JSON object matching an allowed command.",
        "Rule: MongoDB structural validation"
      );
    }
    if ("bulkWrite" in parsed) {
      return fail(
        "ast",
        "bulkWrite",
        "Blocked under read only policy",
        "$bulkWrite and bulkWrite commands are refused under read only profiles.",
        "Rule: MongoDB read only boundary"
      );
    }
    const serialized = JSON.stringify(parsed);
    if (/"\$(out|merge)"/.test(serialized) && /"db"\s*:/.test(serialized)) {
      return fail(
        "scope",
        "Cross DB",
        "Blocked cross database pipeline stage",
        "Pipeline stages targeting another database via a db field are rejected under both read only and write policies.",
        "Rule: MongoDB recursive cross database guard"
      );
    }
    if ("find" in parsed || "aggregate" in parsed || "count" in parsed || "distinct" in parsed) {
      return {
        allowed: true,
        stages,
        title: "Allowed to execute",
        body: "Structural pipeline checks passed. Dispatched with server side maxTimeMS alongside client timeout.",
        ref: "Driver: qdx-mongo",
      };
    }
    return fail(
      "ast",
      "Unknown",
      "Blocked unrecognized command",
      "Only known read commands pass under read only mode. Unknown commands fail closed.",
      "Rule: MongoDB command classifier"
    );
  }

  if (engine === "redis") {
    const first = upper.split(/\s+/)[0];
    if (first === "KEYS" || first === "DUMP") {
      return fail(
        "host",
        first,
        `Blocked unsafe command ${first}`,
        "KEYS can stall single threaded Redis instances and DUMP leaks raw serialized payloads.",
        "Rule: Redis command refusal list"
      );
    }
    if (first === "CONFIG" || first === "ACL") {
      return fail(
        "ast",
        "Destructive",
        "Classified as destructive",
        "CONFIG GET and ACL inspection commands are refused under read only profiles.",
        "Rule: Redis command classification"
      );
    }
    if (first === "SCAN" && !/\bCOUNT\s+\d+/i.test(text)) {
      return fail(
        "scope",
        "Unbounded",
        "Requires explicit COUNT bound",
        "SCAN, HSCAN, SSCAN, and ZSCAN must supply a bounded COUNT within max_rows.",
        "Rule: Redis bounded scan enforcement"
      );
    }
    return {
      allowed: true,
      stages,
      title: "Allowed to execute",
      body: "Passed command classification and bounds. Collection reads preflight MEMORY USAGE and STRLEN before decoding replies (max depth 64).",
      ref: "Driver: qdx-redis",
    };
  }

  if (engine === "sqlite") {
    if (/\b(ATTACH|DETACH)\b/i.test(text) || /\bVACUUM\s+INTO\b/i.test(text)) {
      return fail(
        "host",
        "Attach",
        "Blocked under every policy",
        "ATTACH, DETACH, and VACUUM INTO are refused and SQLITE_LIMIT_ATTACHED is pinned to 0.",
        "Rule: SQLite host boundary"
      );
    }
    return {
      allowed: true,
      stages,
      title: "Allowed to execute",
      body: "Runs with bundled libsqlite3, 64 MiB hard heap limit, and 2 MiB length limit.",
      ref: "Driver: qdx-sqlite",
    };
  }

  return {
    allowed: false,
    stages,
    title: "Unknown engine",
    body: "Select a supported engine ruleset.",
    ref: "",
  };
}

const airlockEngine = document.getElementById("airlock-engine");
const airlockPresets = document.getElementById("airlock-presets");
const airlockInput = document.getElementById("airlock-input");
const airlockRun = document.getElementById("airlock-run");
const airlockError = document.getElementById("airlock-error");
const airlockVerdict = document.getElementById("airlock-verdict");
const verdictTitle = document.getElementById("verdict-title");
const verdictBody = document.getElementById("verdict-body");
const verdictRef = document.getElementById("verdict-ref");
const gateEls = Array.from(document.querySelectorAll("[data-gate]"));
let checkTimer = 0;

function renderAirlockResult(result) {
  gateEls.forEach((el) => {
    const key = el.getAttribute("data-gate");
    const info = result.stages[key];
    el.classList.remove("is-pass", "is-block", "is-checking");
    if (info.status === "pass") el.classList.add("is-pass");
    if (info.status === "block") el.classList.add("is-block");
    el.querySelector(".gate-status").textContent = info.text;
  });

  airlockVerdict.classList.remove("is-pass", "is-block");
  airlockVerdict.classList.add(result.allowed ? "is-pass" : "is-block");
  verdictTitle.textContent = result.title;
  verdictBody.textContent = result.body;
  verdictRef.textContent = result.ref;
}

function runAirlockCheck() {
  if (!airlockInput || !airlockEngine || !airlockError) return;
  const query = airlockInput.value.trim();

  if (!query) {
    airlockError.textContent = "Enter a query or command to check.";
    airlockError.hidden = false;
    airlockInput.focus();
    return;
  }

  airlockError.hidden = true;
  window.clearTimeout(checkTimer);

  gateEls.forEach((el) => {
    el.classList.remove("is-pass", "is-block");
    el.classList.add("is-checking");
    el.querySelector(".gate-status").textContent = "Checking";
  });

  const result = evaluatePolicy(airlockEngine.value, query);
  checkTimer = window.setTimeout(
    () => renderAirlockResult(result),
    REDUCED_MOTION ? 0 : 180
  );
}

function loadAirlockPresets(engine) {
  if (!airlockPresets || !airlockInput) return;
  window.clearTimeout(checkTimer);
  if (airlockError) {
    airlockError.hidden = true;
    airlockError.textContent = "";
  }
  const list = AIRLOCK_PRESETS[engine] || [];
  airlockPresets.innerHTML = "";

  list.forEach((preset, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "preset-btn button-sm";
    btn.textContent = preset.label;
    if (idx === 0) btn.classList.add("is-active");
    btn.addEventListener("click", () => {
      airlockPresets.querySelectorAll(".preset-btn").forEach((item) => item.classList.remove("is-active"));
      btn.classList.add("is-active");
      airlockInput.value = preset.query;
      runAirlockCheck();
    });
    airlockPresets.appendChild(btn);
  });

  if (list[0]) {
    airlockInput.value = list[0].query;
    renderAirlockResult(evaluatePolicy(engine, list[0].query));
  }
}

if (airlockEngine && airlockRun) {
  airlockEngine.addEventListener("change", () => loadAirlockPresets(airlockEngine.value));
  airlockRun.addEventListener("click", runAirlockCheck);
  airlockInput?.addEventListener("input", () => {
    if (airlockError && !airlockError.hidden) {
      airlockError.hidden = true;
      airlockError.textContent = "";
    }
  });
  loadAirlockPresets(airlockEngine.value);
}

/* --------------------------------------------------------------------------
   9. Mandatory Tagline Reveal (B11: word by word on rAF scroll listener)
   -------------------------------------------------------------------------- */
const taglineEl = document.getElementById("tagline-reveal");
let taglineWords = [];

if (taglineEl) {
  const words = taglineEl.textContent.trim().split(/\s+/);
  taglineEl.textContent = "";
  taglineWords = words.map((word, index) => {
    const span = document.createElement("span");
    span.className = "tagline-word";
    if (REDUCED_MOTION) span.classList.add("is-lit");
    span.textContent = index < words.length - 1 ? `${word} ` : word;
    taglineEl.appendChild(span);
    return span;
  });
}

function updateTaglineReveal() {
  if (REDUCED_MOTION || !taglineEl || taglineWords.length === 0) return;
  const rect = taglineEl.getBoundingClientRect();
  const vh = window.innerHeight;
  const start = vh * 0.85;
  const end = vh * 0.25;
  const raw = (start - rect.top) / (start - end);
  const progress = Math.max(0, Math.min(1, raw));
  const litCount = Math.round(progress * taglineWords.length);

  taglineWords.forEach((span, idx) => {
    span.classList.toggle("is-lit", idx < litCount);
  });
}
updateTaglineReveal();

/* --------------------------------------------------------------------------
   10. Four Surfaces Switcher + CLI Format Toggle + Real 22 MCP Tools
   -------------------------------------------------------------------------- */
const surfaceTabs = Array.from(document.querySelectorAll("[data-surface-tab]"));
const surfacePanels = {
  workbench: document.getElementById("panel-workbench"),
  cli: document.getElementById("panel-cli"),
  remote: document.getElementById("panel-remote"),
  mcp: document.getElementById("panel-mcp"),
};

surfaceTabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    const key = tab.getAttribute("data-surface-tab");
    surfaceTabs.forEach((item) => item.setAttribute("aria-selected", String(item === tab)));
    positionSegmentedThumb(tab.closest("[data-segmented]"));

    Object.entries(surfacePanels).forEach(([panelKey, panel]) => {
      if (!panel) return;
      if (panelKey === key) {
        panel.hidden = false;
        if (!REDUCED_MOTION) {
          panel.classList.add("is-entering");
          window.requestAnimationFrame(() => {
            window.requestAnimationFrame(() => {
              panel.classList.remove("is-entering");
            });
          });
        }
      } else {
        panel.hidden = true;
      }
    });
  });
});

const cliCode = document.getElementById("cli-code");
const cliFmtBtns = Array.from(document.querySelectorAll("[data-cli-fmt]"));

cliFmtBtns.forEach((btn) => {
  btn.addEventListener("click", () => {
    const fmt = btn.getAttribute("data-cli-fmt");
    cliFmtBtns.forEach((item) => item.classList.toggle("is-active", item === btn));
    if (!cliCode) return;
    cliCode.textContent = `qdx query local-pg "SELECT id, email FROM users LIMIT 25" --format ${fmt}
qdx query local-pg --explain "SELECT * FROM users"
qdx export local-pg users --format csv --output users.csv
qdx connections import dbeaver --dry-run
qdx draft list`;
  });
});

const MCP_TOOLS = [
  { name: "list_connections", cat: "inspect", desc: "List configured profiles without secrets." },
  { name: "list_workspaces", cat: "inspect", desc: "List workspace metadata without paths or URLs." },
  { name: "test_connection", cat: "inspect", desc: "Ping a profile and return server version and latency." },
  { name: "list_schemas", cat: "inspect", desc: "List databases, schemas, tables, and collections." },
  { name: "describe_object", cat: "inspect", desc: "Describe columns, keys, indexes, or Redis prefixes." },
  { name: "suggest_joins", cat: "inspect", desc: "Infer join paths from declared foreign keys." },
  { name: "get_object_stats", cat: "inspect", desc: "Fetch lightweight table or collection statistics." },
  { name: "diagnose_connection", cat: "inspect", desc: "Inspect connectivity and policy configuration." },
  { name: "run_query", cat: "query", desc: "Execute a bounded read only query or command." },
  { name: "explain_query", cat: "query", desc: "Return estimated query plan without analyze." },
  { name: "sample_rows", cat: "query", desc: "Sample up to 50 rows or documents." },
  { name: "count_rows", cat: "query", desc: "Count matching rows through a confined probe." },
  { name: "format_query", cat: "query", desc: "Format SQL or MongoDB text with size caps." },
  { name: "export_query_result", cat: "query", desc: "Format read results in memory as JSON, CSV, or Markdown." },
  { name: "list_saved_queries", cat: "audit", desc: "Browse saved queries for a profile." },
  { name: "list_query_history", cat: "audit", desc: "Read past execution metadata." },
  { name: "list_activity_log", cat: "audit", desc: "Inspect MCP invocation logs and failures." },
  { name: "draft_query", cat: "draft", desc: "Save a reviewable query draft without executing writes." },
  { name: "list_api_collections", cat: "api", desc: "List configured API collections." },
  { name: "describe_api_request", cat: "api", desc: "Inspect endpoint definitions and parameters." },
  { name: "list_api_environments", cat: "api", desc: "List non secret API environment metadata." },
  { name: "draft_api_request", cat: "api", desc: "Propose a request draft for human review." },
];

const mcpGrid = document.getElementById("mcp-tool-grid");
const mcpFilterBtns = Array.from(document.querySelectorAll("[data-mcp-cat]"));

if (mcpGrid) {
  MCP_TOOLS.forEach((tool) => {
    const row = document.createElement("div");
    row.className = "tool-row";
    row.dataset.cat = tool.cat;
    const nameEl = document.createElement("span");
    nameEl.className = "body-6 mono tool-name";
    nameEl.textContent = tool.name;
    const descEl = document.createElement("p");
    descEl.className = "caption-2 tool-desc";
    descEl.textContent = tool.desc;
    row.append(nameEl, descEl);
    mcpGrid.appendChild(row);
  });

  mcpFilterBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const cat = btn.getAttribute("data-mcp-cat");
      mcpFilterBtns.forEach((item) => item.classList.toggle("is-active", item === btn));
      mcpGrid.querySelectorAll(".tool-row").forEach((row) => {
        row.hidden = cat !== "all" && row.dataset.cat !== cat;
      });
    });
  });
}

/* --------------------------------------------------------------------------
   11. IntersectionObserver Scroll Reveals & Active Nav Tracking
   -------------------------------------------------------------------------- */
const revealEls = Array.from(document.querySelectorAll(".reveal"));
if ("IntersectionObserver" in window && !REDUCED_MOTION) {
  const revealObserver = new IntersectionObserver(
    (entries, observer) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.12 }
  );
  revealEls.forEach((el) => revealObserver.observe(el));
} else {
  revealEls.forEach((el) => el.classList.add("is-visible"));
}
