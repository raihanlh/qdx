// Postman-compatible `pm.*` scripting shim for the qdx sandboxed script runtime.
//
// Executed inside a QuickJS context by `script/mod.rs` before the user script runs.
// The host registers these native (Rust) bridge functions on the global object:
//
//   __qdx_log(level, message)                     -> undefined
//   __qdx_uuid()                                  -> "v4 uuid string"
//   __qdx_crypto_hash(algo, dataUtf8)             -> hex digest string
//   __qdx_crypto_hmac(algo, keyUtf8, dataUtf8)    -> hex digest string
//   __qdx_base64_encode(str) / __qdx_base64_decode(str) -> string
//   __qdx_send_request(specJson)                  -> resultJson (see mod.rs)
//
// Boot data arrives as `globalThis.__qdx_boot` (a plain JSON object built by mod.rs).
// Results are collected back through `__qdx_collect_result()` as JSON.
//
// Everything else in this file stays inside the IIFE: user scripts can only reach
// `pm`, `postman`, `console`, `atob`, `btoa`, `require` and the `__qdx_*` bridges.

(function () {
  'use strict';

  var boot = globalThis.__qdx_boot;
  if (!boot || typeof boot !== 'object') {
    throw new Error('__qdx_boot missing: the script shim was not initialized correctly');
  }

  // ---------------------------------------------------------------------------
  // Small shared helpers
  // ---------------------------------------------------------------------------

  function hasOwn(obj, key) {
    return Object.prototype.hasOwnProperty.call(obj, key);
  }

  function isPlainObject(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v);
  }

  function messageOf(err) {
    if (err && typeof err === 'object' && typeof err.message === 'string') {
      return err.message;
    }
    return String(err);
  }

  function shallowCopy(obj) {
    var out = {};
    for (var k in obj) {
      if (hasOwn(obj, k)) {
        out[k] = obj[k];
      }
    }
    return out;
  }

  // Structural deep equality (mirrors chai's `eql` closely enough for scripts).
  function deepEqual(a, b) {
    if (a === b) {
      return true;
    }
    // Treat NaN as equal to itself, like chai does.
    if (typeof a === 'number' && typeof b === 'number' && Number.isNaN(a) && Number.isNaN(b)) {
      return true;
    }
    if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') {
      return false;
    }
    var aIsArray = Array.isArray(a);
    var bIsArray = Array.isArray(b);
    if (aIsArray !== bIsArray) {
      return false;
    }
    if (aIsArray) {
      if (a.length !== b.length) {
        return false;
      }
      for (var i = 0; i < a.length; i++) {
        if (!deepEqual(a[i], b[i])) {
          return false;
        }
      }
      return true;
    }
    var aKeys = Object.keys(a);
    var bKeys = Object.keys(b);
    if (aKeys.length !== bKeys.length) {
      return false;
    }
    for (var j = 0; j < aKeys.length; j++) {
      var key = aKeys[j];
      if (!hasOwn(b, key) || !deepEqual(a[key], b[key])) {
        return false;
      }
    }
    return true;
  }

  function typeOfValue(v) {
    if (v === null) {
      return 'null';
    }
    if (Array.isArray(v)) {
      return 'array';
    }
    var t = typeof v;
    if (t === 'object' && v.constructor && typeof v.constructor.name === 'string') {
      return v.constructor.name.toLowerCase();
    }
    return t;
  }

  function fmt(v) {
    try {
      return JSON.stringify(v);
    } catch (e) {
      return String(v);
    }
  }

  // ---------------------------------------------------------------------------
  // Variable scopes
  // ---------------------------------------------------------------------------

  var state = {
    tests: [],
    nextRequest: { set: false, target: null },
    requestTouched: false,
    scopes: {
      local: shallowCopy(boot.scopes && boot.scopes.local ? boot.scopes.local : {}),
      iterationData: shallowCopy(boot.scopes && boot.scopes.iterationData ? boot.scopes.iterationData : {}),
      environment: shallowCopy(boot.scopes && boot.scopes.environment ? boot.scopes.environment : {}),
      collectionVariables: shallowCopy(boot.scopes && boot.scopes.collectionVariables ? boot.scopes.collectionVariables : {}),
      globals: shallowCopy(boot.scopes && boot.scopes.globals ? boot.scopes.globals : {})
    }
  };

  var MAX_TESTS = 1000;

  function recordTest(name, passed, error) {
    if (state.tests.length >= MAX_TESTS) {
      return;
    }
    state.tests.push({ name: name, passed: passed, error: error });
  }

  function requireStringValue(value, context) {
    if (value === undefined || value === null || typeof value === 'object' || typeof value === 'function') {
      throw new TypeError(context + ' expects a string value, got ' + typeOfValue(value));
    }
    return String(value);
  }

  var VAR_PRECEDENCE = ['local', 'iterationData', 'environment', 'collectionVariables', 'globals'];

  function resolveVariable(key) {
    for (var i = 0; i < VAR_PRECEDENCE.length; i++) {
      var store = state.scopes[VAR_PRECEDENCE[i]];
      if (hasOwn(store, key)) {
        return store[key];
      }
    }
    return undefined;
  }

  var TEMPLATE_RE = /\{\{\s*([^{}]+?)\s*\}\}/g;

  function replaceIn(template) {
    if (template === undefined || template === null) {
      return '';
    }
    var tpl = String(template);
    return tpl.replace(TEMPLATE_RE, function (match, key) {
      var value = resolveVariable(key);
      return value === undefined ? match : String(value);
    });
  }

  function makeScope(name, readOnly) {
    return {
      get: function (key) {
        if (typeof key !== 'string') {
          throw new TypeError(name + '.get expects a string key');
        }
        var store = state.scopes[name];
        return hasOwn(store, key) ? store[key] : undefined;
      },
      set: function (key, value) {
        if (readOnly) {
          // Iteration data is supplied per-run and cannot be persisted, so writes
          // are accepted but silently dropped (Postman treats the scope as frozen).
          return;
        }
        if (typeof key !== 'string') {
          throw new TypeError(name + '.set expects a string key');
        }
        state.scopes[name][key] = requireStringValue(value, name + '.set');
      },
      unset: function (key) {
        if (typeof key !== 'string') {
          throw new TypeError(name + '.unset expects a string key');
        }
        delete state.scopes[name][key];
        return true;
      },
      has: function (key) {
        if (typeof key !== 'string') {
          throw new TypeError(name + '.has expects a string key');
        }
        return hasOwn(state.scopes[name], key);
      },
      toObject: function () {
        return shallowCopy(state.scopes[name]);
      },
      replaceIn: replaceIn
    };
  }

  var variablesScope = {
    get: function (key) {
      if (typeof key !== 'string') {
        throw new TypeError('pm.variables.get expects a string key');
      }
      return resolveVariable(key);
    },
    set: function (key, value) {
      if (typeof key !== 'string') {
        throw new TypeError('pm.variables.set expects a string key');
      }
      state.scopes.local[key] = requireStringValue(value, 'pm.variables.set');
    },
    unset: function (key) {
      if (typeof key !== 'string') {
        throw new TypeError('pm.variables.unset expects a string key');
      }
      delete state.scopes.local[key];
      return true;
    },
    has: function (key) {
      if (typeof key !== 'string') {
        throw new TypeError('pm.variables.has expects a string key');
      }
      return resolveVariable(key) !== undefined;
    },
    toObject: function () {
      // Lower-precedence scopes first so higher precedence overwrites.
      var out = {};
      for (var i = VAR_PRECEDENCE.length - 1; i >= 0; i--) {
        var store = state.scopes[VAR_PRECEDENCE[i]];
        for (var k in store) {
          if (hasOwn(store, k)) {
            out[k] = store[k];
          }
        }
      }
      return out;
    },
    replaceIn: replaceIn
  };

  // ---------------------------------------------------------------------------
  // Request / response wrappers
  // ---------------------------------------------------------------------------

  function normalizeHeaderRow(row) {
    if (row === null || typeof row !== 'object') {
      throw new TypeError('header rows must be objects with key/value');
    }
    return {
      key: String(row.key == null ? '' : row.key),
      value: row.value == null ? '' : String(row.value),
      enabled: row.enabled === undefined ? true : !!row.enabled
    };
  }

  function findHeaderIndex(rows, name) {
    var lower = String(name).toLowerCase();
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].enabled && rows[i].key.toLowerCase() === lower) {
        return i;
      }
    }
    return -1;
  }

  function makeHeaderBag(rows, markTouched) {
    return {
      add: function (row) {
        rows.push(normalizeHeaderRow(row));
        markTouched();
        return this;
      },
      upsert: function (row) {
        var normalized = normalizeHeaderRow(row);
        var idx = findHeaderIndex(rows, normalized.key);
        if (idx >= 0) {
          rows[idx].value = normalized.value;
          rows[idx].enabled = normalized.enabled;
        } else {
          rows.push(normalized);
        }
        markTouched();
        return this;
      },
      remove: function (name) {
        var lower = String(name).toLowerCase();
        var removed = false;
        for (var i = rows.length - 1; i >= 0; i--) {
          if (rows[i].key.toLowerCase() === lower) {
            rows.splice(i, 1);
            removed = true;
          }
        }
        markTouched();
        return removed;
      },
      get: function (name) {
        var idx = findHeaderIndex(rows, name);
        return idx >= 0 ? rows[idx].value : undefined;
      },
      has: function (name) {
        return findHeaderIndex(rows, name) >= 0;
      },
      toObject: function () {
        var out = {};
        for (var i = 0; i < rows.length; i++) {
          if (rows[i].enabled) {
            out[rows[i].key] = rows[i].value;
          }
        }
        return out;
      },
      all: function () {
        return rows.slice();
      }
    };
  }

  function makeCookieBag(rows) {
    return {
      has: function (name) {
        var wanted = String(name);
        for (var i = 0; i < rows.length; i++) {
          if (rows[i].name === wanted) {
            return true;
          }
        }
        return false;
      },
      get: function (name) {
        var wanted = String(name);
        for (var i = 0; i < rows.length; i++) {
          if (rows[i].name === wanted) {
            return rows[i].value;
          }
        }
        return undefined;
      },
      toObject: function () {
        var out = {};
        for (var i = 0; i < rows.length; i++) {
          out[rows[i].name] = rows[i].value;
        }
        return out;
      },
      all: function () {
        return rows.slice();
      }
    };
  }

  function normalizeCookieRow(row) {
    if (row === null || typeof row !== 'object') {
      throw new TypeError('cookie rows must be objects');
    }
    return {
      name: String(row.name == null ? '' : row.name),
      value: String(row.value == null ? '' : row.value),
      domain: String(row.domain == null ? '' : row.domain),
      path: String(row.path == null ? '/' : row.path),
      secure: !!row.secure,
      httpOnly: !!row.httpOnly
    };
  }

  function makeUrlWrapper(urlStr) {
    var s = String(urlStr);
    return {
      toString: function () {
        return s;
      },
      valueOf: function () {
        return s;
      },
      toObject: function () {
        var out = {};
        var idx = s.indexOf('?');
        if (idx < 0) {
          return out;
        }
        var query = s.slice(idx + 1);
        var hash = query.indexOf('#');
        if (hash >= 0) {
          query = query.slice(0, hash);
        }
        var parts = query.split('&');
        for (var i = 0; i < parts.length; i++) {
          if (!parts[i]) {
            continue;
          }
          var eq = parts[i].indexOf('=');
          var key = eq >= 0 ? parts[i].slice(0, eq) : parts[i];
          var value = eq >= 0 ? parts[i].slice(eq + 1) : '';
          try {
            key = decodeURIComponent(key);
            value = decodeURIComponent(value);
          } catch (e) {
            // keep raw on malformed escapes
          }
          out[key] = value;
        }
        return out;
      }
    };
  }

  function coerceUrlString(v) {
    if (typeof v === 'string') {
      return v;
    }
    if (v && typeof v === 'object' && typeof v.toString === 'function') {
      return String(v.toString());
    }
    if (v === undefined || v === null) {
      return '';
    }
    return String(v);
  }

  var reqMethod = String(boot.request && boot.request.method ? boot.request.method : 'GET');
  var reqUrl = String(boot.request && boot.request.url ? boot.request.url : '');
  var headerRows = (boot.request && boot.request.headers ? boot.request.headers : []).map(normalizeHeaderRow);
  var bodyMode = boot.request && boot.request.body ? String(boot.request.body.mode || 'raw') : 'none';
  var bodyRaw = boot.request && boot.request.body ? String(boot.request.body.raw || '') : '';

  function markRequestTouched() {
    state.requestTouched = true;
  }

  var headerBag = makeHeaderBag(headerRows, markRequestTouched);

  function makeRequestBody() {
    return {
      get mode() {
        return bodyMode;
      },
      set mode(v) {
        bodyMode = String(v == null ? 'none' : v);
        markRequestTouched();
      },
      get raw() {
        return bodyRaw;
      },
      set raw(v) {
        bodyMode = 'raw';
        bodyRaw = v == null ? '' : String(v);
        markRequestTouched();
      },
      update: function (input) {
        if (typeof input === 'string') {
          bodyMode = 'raw';
          bodyRaw = input;
        } else if (input && typeof input === 'object') {
          if (input.raw !== undefined) {
            bodyMode = 'raw';
            bodyRaw = String(input.raw);
          } else if (input.mode !== undefined) {
            bodyMode = String(input.mode);
          }
        } else {
          throw new TypeError('pm.request.body.update expects a string or an object');
        }
        markRequestTouched();
      }
    };
  }

  var requestObj = {};
  Object.defineProperty(requestObj, 'method', {
    get: function () {
      return reqMethod;
    },
    set: function (v) {
      reqMethod = String(v).toUpperCase();
      markRequestTouched();
    }
  });
  Object.defineProperty(requestObj, 'url', {
    get: function () {
      return makeUrlWrapper(reqUrl);
    },
    set: function (v) {
      reqUrl = coerceUrlString(v);
      markRequestTouched();
    }
  });
  Object.defineProperty(requestObj, 'body', {
    get: function () {
      return makeRequestBody();
    },
    set: function () {
      throw new TypeError('pm.request.body is read-only; set pm.request.body.raw instead');
    }
  });
  requestObj.headers = headerBag;

  // ---------------------------------------------------------------------------
  // Assertion engine (chai BDD subset)
  // ---------------------------------------------------------------------------

  function Assertion(subject) {
    this._subject = subject;
    this._negate = false;
    this._deep = false;
    this._isResponse = subject !== null && typeof subject === 'object' && typeof subject.code === 'number';
  }

  Assertion.prototype._check = function (condition, positiveMessage) {
    var pass = !!condition;
    if (this._negate) {
      pass = !pass;
    }
    if (!pass) {
      throw new Error(positiveMessage);
    }
  };

  Assertion.prototype._phrase = function () {
    return this._negate ? ' not' : '';
  };

  var LANGUAGE_CHAINS = ['to', 'be', 'been', 'is', 'and', 'has', 'have', 'with', 'that', 'which', 'but', 'does', 'at', 'of', 'same'];
  for (var ci = 0; ci < LANGUAGE_CHAINS.length; ci++) {
    (function (chain) {
      Object.defineProperty(Assertion.prototype, chain, {
        get: function () {
          return this;
        }
      });
    })(LANGUAGE_CHAINS[ci]);
  }

  Object.defineProperty(Assertion.prototype, 'deep', {
    get: function () {
      this._deep = true;
      return this;
    }
  });

  Object.defineProperty(Assertion.prototype, 'not', {
    get: function () {
      this._negate = !this._negate;
      return this;
    }
  });

  Assertion.prototype.equal = function (expected) {
    var actual = this._subject;
    var pass = this._deep ? deepEqual(actual, expected) : (actual === expected || (typeof actual === 'number' && typeof expected === 'number' && Number.isNaN(actual) && Number.isNaN(expected)));
    this._check(pass, 'expected ' + fmt(actual) + this._phrase() + ' to equal ' + fmt(expected));
    return this;
  };
  Assertion.prototype.equals = Assertion.prototype.equal;
  Assertion.prototype.eq = Assertion.prototype.equal;

  Assertion.prototype.eql = function (expected) {
    var actual = this._subject;
    this._check(deepEqual(actual, expected), 'expected ' + fmt(actual) + this._phrase() + ' to deeply equal ' + fmt(expected));
    return this;
  };

  Assertion.prototype.a = function (type) {
    if (type !== undefined && type !== null) {
      var actualType = typeOfValue(this._subject);
      var wanted = String(type).toLowerCase();
      this._check(actualType === wanted, 'expected ' + fmt(this._subject) + this._phrase() + ' to be a ' + wanted + ' (got ' + actualType + ')');
    }
    return this;
  };
  Assertion.prototype.an = Assertion.prototype.a;

  Assertion.prototype.include = function (needle) {
    var subject = this._subject;
    var pass;
    if (typeof subject === 'string') {
      pass = subject.indexOf(String(needle)) !== -1;
    } else if (Array.isArray(subject)) {
      pass = false;
      for (var i = 0; i < subject.length; i++) {
        if (deepEqual(subject[i], needle)) {
          pass = true;
          break;
        }
      }
    } else if (isPlainObject(subject)) {
      pass = typeof needle === 'string' && hasOwn(subject, needle);
    } else {
      pass = false;
    }
    this._check(pass, 'expected ' + fmt(subject) + this._phrase() + ' to include ' + fmt(needle));
    return this;
  };
  Assertion.prototype.contains = Assertion.prototype.include;
  Assertion.prototype.contain = Assertion.prototype.include;

  Assertion.prototype.property = function (name, value) {
    var subject = this._subject;
    var has = subject !== null && subject !== undefined && (typeof subject === 'object' || typeof subject === 'function') && hasOwn(Object(subject), String(name));
    if (value === undefined) {
      this._check(has, 'expected ' + fmt(subject) + this._phrase() + ' to have a property ' + fmt(name));
    } else {
      var val = has ? Object(subject)[String(name)] : undefined;
      this._check(has && deepEqual(val, value), 'expected ' + fmt(subject) + this._phrase() + ' to have a property ' + fmt(name) + ' equal to ' + fmt(value));
    }
    return this;
  };

  Assertion.prototype.lengthOf = function (n) {
    var subject = this._subject;
    var length = subject === null || subject === undefined ? undefined : subject.length;
    this._check(typeof length === 'number' && length === n, 'expected ' + fmt(subject) + this._phrase() + ' to have a length of ' + n);
    return this;
  };
  Assertion.prototype.length = Assertion.prototype.lengthOf;

  Assertion.prototype.above = function (n) {
    this._check(typeof this._subject === 'number' && this._subject > n, 'expected ' + fmt(this._subject) + this._phrase() + ' to be above ' + n);
    return this;
  };
  Assertion.prototype.greaterThan = Assertion.prototype.above;

  Assertion.prototype.below = function (n) {
    this._check(typeof this._subject === 'number' && this._subject < n, 'expected ' + fmt(this._subject) + this._phrase() + ' to be below ' + n);
    return this;
  };
  Assertion.prototype.lessThan = Assertion.prototype.below;

  Assertion.prototype.least = function (n) {
    this._check(typeof this._subject === 'number' && this._subject >= n, 'expected ' + fmt(this._subject) + this._phrase() + ' to be at least ' + n);
    return this;
  };

  Assertion.prototype.most = function (n) {
    this._check(typeof this._subject === 'number' && this._subject <= n, 'expected ' + fmt(this._subject) + this._phrase() + ' to be at most ' + n);
    return this;
  };

  Assertion.prototype.match = function (re) {
    var subject = typeof this._subject === 'string' ? this._subject : String(this._subject);
    this._check(re instanceof RegExp ? re.test(subject) : new RegExp(String(re)).test(subject), 'expected ' + fmt(this._subject) + this._phrase() + ' to match ' + fmt(String(re)));
    return this;
  };

  Assertion.prototype.oneOf = function (list) {
    var subject = this._subject;
    var pass = Array.isArray(list);
    if (pass) {
      pass = false;
      for (var i = 0; i < list.length; i++) {
        if (deepEqual(list[i], subject)) {
          pass = true;
          break;
        }
      }
    }
    this._check(pass, 'expected ' + fmt(subject) + this._phrase() + ' to be one of ' + fmt(list));
    return this;
  };

  Assertion.prototype.keys = function (expected) {
    var subject = isPlainObject(this._subject) ? this._subject : Object(this._subject);
    var actual = Object.keys(subject).sort();
    var wanted = (Array.isArray(expected) ? expected : Array.prototype.slice.call(arguments)).map(String).sort();
    this._check(deepEqual(actual, wanted), 'expected keys ' + fmt(actual) + this._phrase() + ' to equal ' + fmt(wanted));
    return this;
  };

  Assertion.prototype.instanceOf = function (ctor) {
    this._check(this._subject instanceof ctor, 'expected ' + fmt(this._subject) + this._phrase() + ' to be an instance of the given constructor');
    return this;
  };

  function defineBooleanGetter(name, check, message) {
    Object.defineProperty(Assertion.prototype, name, {
      get: function () {
        this._check(check(this._subject), message(this._subject, this._phrase()));
        return this;
      }
    });
  }

  defineBooleanGetter('true', function (s) { return s === true; }, function (s, p) { return 'expected ' + fmt(s) + p + ' to be true'; });
  defineBooleanGetter('false', function (s) { return s === false; }, function (s, p) { return 'expected ' + fmt(s) + p + ' to be false'; });
  defineBooleanGetter('null', function (s) { return s === null; }, function (s, p) { return 'expected ' + fmt(s) + p + ' to be null'; });
  defineBooleanGetter('undefined', function (s) { return s === undefined; }, function (s, p) { return 'expected ' + fmt(s) + p + ' to be undefined'; });
  defineBooleanGetter('exist', function (s) { return s !== null && s !== undefined; }, function (s, p) { return 'expected ' + fmt(s) + p + ' to exist'; });
  defineBooleanGetter('empty', function (s) {
    if (s === null || s === undefined) return true;
    if (typeof s === 'string' || Array.isArray(s)) return s.length === 0;
    if (isPlainObject(s)) return Object.keys(s).length === 0;
    return false;
  }, function (s, p) { return 'expected ' + fmt(s) + p + ' to be empty'; });
  defineBooleanGetter('ok', function (s) {
    if (s !== null && typeof s === 'object' && typeof s.code === 'number') {
      return s.code >= 200 && s.code < 300;
    }
    return !!s;
  }, function (s, p) { return 'expected ' + fmt(s) + p + ' to be ok'; });

  Object.defineProperty(Assertion.prototype, 'json', {
    get: function () {
      var subject = this._subject;
      var pass = false;
      var contentType = '';
      if (subject !== null && typeof subject === 'object' && typeof subject.code === 'number') {
        contentType = String((subject.headers && subject.headers.get('Content-Type')) || '');
        if (contentType.toLowerCase().indexOf('json') !== -1) {
          pass = true;
        } else {
          try {
            subject.json();
            pass = true;
          } catch (e) {
            pass = false;
          }
        }
      } else if (typeof subject === 'string') {
        try {
          JSON.parse(subject);
          pass = true;
        } catch (e) {
          pass = false;
        }
      }
      this._check(pass, 'expected subject' + this._phrase() + ' to be JSON');
      return this;
    }
  });

  Assertion.prototype.status = function (n) {
    var subject = this._subject;
    this._check(subject !== null && typeof subject === 'object' && subject.code === n, 'expected response status' + this._phrase() + ' to be ' + n + ' (got ' + fmt(subject && subject.code) + ')');
    return this;
  };

  Assertion.prototype.header = function (name, value) {
    var subject = this._subject;
    var headers = subject !== null && typeof subject === 'object' ? subject.headers : null;
    var actual = headers && typeof headers.get === 'function' ? headers.get(String(name)) : undefined;
    if (value === undefined) {
      this._check(actual !== undefined, 'expected response' + this._phrase() + ' to have header ' + name);
    } else {
      this._check(actual === String(value), 'expected response header ' + name + this._phrase() + ' to equal ' + value + ' (got ' + fmt(actual) + ')');
    }
    return this;
  };

  // ---------------------------------------------------------------------------
  // pm.test
  // ---------------------------------------------------------------------------

  function pmTest(name, fn) {
    if (typeof fn !== 'function') {
      throw new TypeError('pm.test(name, fn) expects a function');
    }
    var label = name === undefined || name === null ? '' : String(name);
    try {
      if (fn.length > 0) {
        var doneError = null;
        var doneCalled = false;
        fn(function done(err) {
          doneCalled = true;
          if (err !== null && err !== undefined) {
            doneError = err;
          }
        });
        if (doneError !== null) {
          recordTest(label, false, messageOf(doneError));
        } else {
          recordTest(label, true, null);
        }
      } else {
        fn();
        recordTest(label, true, null);
      }
    } catch (e) {
      recordTest(label, false, messageOf(e));
    }
  }

  // ---------------------------------------------------------------------------
  // pm.sendRequest
  // ---------------------------------------------------------------------------

  function normalizeSendSpec(spec) {
    var out = { method: 'GET', url: '', headers: {}, body: null };
    if (typeof spec === 'string') {
      out.url = spec;
    } else if (spec && typeof spec === 'object') {
      if (typeof spec.url === 'string' && spec.url) {
        out.url = spec.url;
      } else if (spec.url && typeof spec.url === 'object' && typeof spec.url.toString === 'function') {
        out.url = spec.url.toString();
      } else if (typeof spec.href === 'string') {
        out.url = spec.href;
      }
      out.method = String(spec.method || 'GET').toUpperCase();
      var headerSource = spec.header || spec.headers;
      if (Array.isArray(headerSource)) {
        for (var i = 0; i < headerSource.length; i++) {
          var row = headerSource[i];
          if (row && typeof row === 'object') {
            var key = row.key != null ? String(row.key) : (row.name != null ? String(row.name) : '');
            if (key) {
              out.headers[key] = row.value == null ? '' : String(row.value);
            }
          }
        }
      } else if (headerSource && typeof headerSource === 'object') {
        for (var k in headerSource) {
          if (hasOwn(headerSource, k)) {
            out.headers[k] = headerSource[k] == null ? '' : String(headerSource[k]);
          }
        }
      }
      var body = spec.body;
      if (typeof body === 'string') {
        out.body = body;
      } else if (body && typeof body === 'object') {
        if (typeof body.raw === 'string') {
          out.body = body.raw;
        } else if (Array.isArray(body.urlencoded) || Array.isArray(body.formdata)) {
          var rows = body.urlencoded || body.formdata;
          var pieces = [];
          for (var j = 0; j < rows.length; j++) {
            if (rows[j] && typeof rows[j] === 'object' && rows[j].key != null) {
              pieces.push(encodeURIComponent(String(rows[j].key)) + '=' + encodeURIComponent(rows[j].value == null ? '' : String(rows[j].value)));
            }
          }
          out.body = pieces.join('&');
        } else {
          out.body = JSON.stringify(body);
        }
      }
    } else {
      throw new TypeError('pm.sendRequest expects a URL string or a request object');
    }
    if (!out.url) {
      throw new TypeError('pm.sendRequest spec is missing a url');
    }
    return out;
  }

  function makeSendResponse(r) {
    var headerRows = [];
    var rawHeaders = r.headers || [];
    for (var i = 0; i < rawHeaders.length; i++) {
      var pair = rawHeaders[i];
      if (Array.isArray(pair) && pair.length >= 2) {
        headerRows.push({ key: String(pair[0]), value: pair[1] == null ? '' : String(pair[1]), enabled: true });
      }
    }
    var resp = {
      code: typeof r.status === 'number' ? r.status : 0,
      status: String(r.statusText == null ? '' : r.statusText),
      responseTime: typeof r.responseTimeMs === 'number' ? r.responseTimeMs : 0,
      headers: makeHeaderBag(headerRows, function () {}),
      cookies: makeCookieBag([]),
      text: function () {
        return String(r.body == null ? '' : r.body);
      },
      json: function () {
        return JSON.parse(resp.text());
      }
    };
    Object.defineProperty(resp, 'to', {
      get: function () {
        return new Assertion(resp);
      }
    });
    return resp;
  }

  function pmSendRequest(spec, cb) {
    if (typeof cb !== 'function') {
      throw new TypeError('pm.sendRequest(request, callback) expects a callback');
    }
    var specJson;
    try {
      specJson = JSON.stringify(normalizeSendSpec(spec));
    } catch (e) {
      cb(e, null);
      return;
    }
    if (!boot.allowSendRequest) {
      cb(new Error('pm.sendRequest is disabled for this script'), null);
      return;
    }
    var raw;
    try {
      raw = globalThis.__qdx_send_request(specJson);
    } catch (e) {
      cb(e, null);
      return;
    }
    var parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (e2) {
      cb(new Error('pm.sendRequest bridge returned invalid JSON'), null);
      return;
    }
    if (!parsed || parsed.ok !== true) {
      cb(new Error((parsed && parsed.error) || 'pm.sendRequest failed'), null);
      return;
    }
    cb(null, makeSendResponse(parsed.response || {}));
  }

  // ---------------------------------------------------------------------------
  // setNextRequest
  // ---------------------------------------------------------------------------

  function setNextRequest(target) {
    if (target === undefined || target === null) {
      state.nextRequest = { set: true, target: null };
    } else {
      state.nextRequest = { set: true, target: String(target) };
    }
  }

  // ---------------------------------------------------------------------------
  // console
  // ---------------------------------------------------------------------------

  function formatConsoleArg(v) {
    if (typeof v === 'string') {
      return v;
    }
    if (v === undefined) {
      return 'undefined';
    }
    if (v === null) {
      return 'null';
    }
    if (typeof v === 'number' || typeof v === 'boolean') {
      return String(v);
    }
    if (typeof v === 'function') {
      return '[Function' + (v.name ? ': ' + v.name : '') + ']';
    }
    try {
      return JSON.stringify(v);
    } catch (e) {
      return String(v);
    }
  }

  function emitConsole(level, args) {
    var parts = [];
    for (var i = 0; i < args.length; i++) {
      parts.push(formatConsoleArg(args[i]));
    }
    globalThis.__qdx_log(level, parts.join(' '));
  }

  globalThis.console = {
    log: function () { emitConsole('log', arguments); },
    info: function () { emitConsole('info', arguments); },
    warn: function () { emitConsole('warn', arguments); },
    error: function () { emitConsole('error', arguments); },
    debug: function () { emitConsole('log', arguments); }
  };

  // ---------------------------------------------------------------------------
  // atob / btoa (delegated to native bridges)
  // ---------------------------------------------------------------------------

  globalThis.btoa = function (s) {
    return globalThis.__qdx_base64_encode(String(s));
  };
  globalThis.atob = function (s) {
    return globalThis.__qdx_base64_decode(String(s));
  };

  // ---------------------------------------------------------------------------
  // Pure-JS byte helpers (hex / base64 / utf8) for require() modules
  // ---------------------------------------------------------------------------

  var B64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

  function hexToBytes(hex) {
    if (hex.length % 2 !== 0) {
      throw new Error('hex string must have an even length');
    }
    var out = [];
    for (var i = 0; i < hex.length; i += 2) {
      out.push(parseInt(hex.slice(i, i + 2), 16));
    }
    return out;
  }

  function bytesToHex(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) {
      out += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
    }
    return out;
  }

  function bytesToBase64(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i += 3) {
      var b0 = bytes[i];
      var b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
      var b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      out += B64_ALPHABET[b0 >> 2];
      out += B64_ALPHABET[((b0 & 3) << 4) | (b1 >> 4)];
      out += i + 1 < bytes.length ? B64_ALPHABET[((b1 & 15) << 2) | (b2 >> 6)] : '=';
      out += i + 2 < bytes.length ? B64_ALPHABET[b2 & 63] : '=';
    }
    return out;
  }

  function base64ToBytes(str) {
    var clean = String(str).replace(/[^A-Za-z0-9+/=]/g, '');
    var out = [];
    for (var i = 0; i < clean.length; i += 4) {
      var chunk = clean.slice(i, i + 4);
      var n = 0;
      for (var j = 0; j < 4; j++) {
        n = n << 6;
        if (chunk[j] !== '=') {
          n |= B64_ALPHABET.indexOf(chunk[j]);
        }
      }
      out.push((n >> 16) & 255);
      if (chunk.length > 2 && chunk[2] !== '=') {
        out.push((n >> 8) & 255);
      }
      if (chunk.length > 3 && chunk[3] !== '=') {
        out.push(n & 255);
      }
    }
    return out;
  }

  function utf8Encode(str) {
    var out = [];
    for (var i = 0; i < str.length; i++) {
      var code = str.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
        var next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
          i++;
        }
      }
      if (code < 0x80) {
        out.push(code);
      } else if (code < 0x800) {
        out.push(0xc0 | (code >> 6), 0x80 | (code & 63));
      } else if (code < 0x10000) {
        out.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
      } else {
        out.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 63), 0x80 | ((code >> 6) & 63), 0x80 | (code & 63));
      }
    }
    return out;
  }

  function utf8Decode(bytes) {
    var out = '';
    var i = 0;
    while (i < bytes.length) {
      var b = bytes[i];
      var code;
      if (b < 0x80) {
        code = b;
        i += 1;
      } else if (b < 0xe0) {
        code = ((b & 31) << 6) | (bytes[i + 1] & 63);
        i += 2;
      } else if (b < 0xf0) {
        code = ((b & 15) << 12) | ((bytes[i + 1] & 63) << 6) | (bytes[i + 2] & 63);
        i += 3;
      } else {
        code = ((b & 7) << 18) | ((bytes[i + 1] & 63) << 12) | ((bytes[i + 2] & 63) << 6) | (bytes[i + 3] & 63);
        i += 4;
      }
      if (code >= 0x10000) {
        code -= 0x10000;
        out += String.fromCharCode(0xd800 + (code >> 10), 0xdc00 + (code & 1023));
      } else {
        out += String.fromCharCode(code);
      }
    }
    return out;
  }

  function makeWordArray(hex) {
    var bytes = hexToBytes(hex);
    var words = [];
    for (var i = 0; i < bytes.length; i += 4) {
      words.push(
        (((bytes[i] || 0) << 24) | ((bytes[i + 1] || 0) << 16) | ((bytes[i + 2] || 0) << 8) | (bytes[i + 3] || 0)) | 0
      );
    }
    return {
      words: words,
      sigBytes: bytes.length,
      toString: function (enc) {
        return encodingToString(enc, hex);
      }
    };
  }

  function encodingToString(enc, hex) {
    if (enc && typeof enc.stringify === 'function') {
      return enc.stringify(makeWordArray(hex));
    }
    return hex;
  }

  // ---------------------------------------------------------------------------
  // require() modules
  // ---------------------------------------------------------------------------

  function makeCryptoJs() {
    function hashFn(algo) {
      return function (message) {
        return makeWordArray(globalThis.__qdx_crypto_hash(algo, String(message)));
      };
    }
    function hmacFn(algo) {
      return function (message, key) {
        if (typeof key !== 'string') {
          throw new TypeError('Hmac' + algo + ' expects a string key in the qdx sandbox');
        }
        return makeWordArray(globalThis.__qdx_crypto_hmac(algo, key, String(message)));
      };
    }
    var encHex = {
      stringify: function (wordArray) {
        return bytesToHex(wordArrayToBytes(wordArray));
      }
    };
    var encBase64 = {
      stringify: function (wordArray) {
        return bytesToBase64(wordArrayToBytes(wordArray));
      }
    };
    var encUtf8 = {
      stringify: function (wordArray) {
        return utf8Decode(wordArrayToBytes(wordArray));
      }
    };
    function wordArrayToBytes(wordArray) {
      var words = wordArray && wordArray.words ? wordArray.words : [];
      var sig = wordArray && typeof wordArray.sigBytes === 'number' ? wordArray.sigBytes : words.length * 4;
      var out = [];
      for (var i = 0; i < words.length && out.length < sig; i++) {
        var w = words[i] | 0;
        out.push((w >>> 24) & 255, (w >>> 16) & 255, (w >>> 8) & 255, w & 255);
      }
      return out.slice(0, sig);
    }
    var cryptoJs = {
      SHA256: hashFn('sha256'),
      SHA512: hashFn('sha512'),
      SHA384: hashFn('sha384'),
      SHA1: hashFn('sha1'),
      MD5: hashFn('md5'),
      HmacSHA256: hmacFn('sha256'),
      HmacSHA512: hmacFn('sha512'),
      HmacSHA1: hmacFn('sha1'),
      enc: { Hex: encHex, Base64: encBase64, Utf8: encUtf8 },
      lib: {
        WordArray: {
          create: function (hex) {
            return makeWordArray(typeof hex === 'string' ? hex : '');
          }
        }
      }
    };
    return cryptoJs;
  }

  function makeLodash() {
    function toPath(path) {
      if (Array.isArray(path)) {
        return path.map(String);
      }
      return String(path)
        .replace(/\[(\d+)\]/g, '.$1')
        .split('.')
        .filter(function (p) {
          return p !== '';
        });
    }
    function get(obj, path, defaultValue) {
      var parts = toPath(path);
      var cur = obj;
      for (var i = 0; i < parts.length; i++) {
        if (cur === null || cur === undefined) {
          return defaultValue;
        }
        cur = cur[parts[i]];
      }
      return cur === undefined ? defaultValue : cur;
    }
    function has(obj, path) {
      var parts = toPath(path);
      var cur = obj;
      for (var i = 0; i < parts.length; i++) {
        if (cur === null || cur === undefined || !hasOwn(Object(cur), parts[i])) {
          return false;
        }
        cur = cur[parts[i]];
      }
      return true;
    }
    function isEmpty(v) {
      if (v === null || v === undefined) {
        return true;
      }
      if (typeof v === 'string' || Array.isArray(v)) {
        return v.length === 0;
      }
      if (isPlainObject(v)) {
        return Object.keys(v).length === 0;
      }
      return false;
    }
    function uniqKey(v) {
      return typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v) + ':' + typeof v;
    }
    function uniq(arr) {
      var seen = {};
      var out = [];
      for (var i = 0; i < arr.length; i++) {
        var k = uniqKey(arr[i]);
        if (!hasOwn(seen, k)) {
          seen[k] = true;
          out.push(arr[i]);
        }
      }
      return out;
    }
    function flatten(arr) {
      var out = [];
      for (var i = 0; i < arr.length; i++) {
        if (Array.isArray(arr[i])) {
          for (var j = 0; j < arr[i].length; j++) {
            out.push(arr[i][j]);
          }
        } else {
          out.push(arr[i]);
        }
      }
      return out;
    }
    function chunk(arr, size) {
      var n = Number(size);
      if (!Array.isArray(arr) || !n || n < 1) {
        return [];
      }
      var out = [];
      for (var i = 0; i < arr.length; i += n) {
        out.push(arr.slice(i, i + n));
      }
      return out;
    }
    function pick(obj, keys) {
      var out = {};
      var list = Array.isArray(keys) ? keys : Array.prototype.slice.call(arguments, 1);
      for (var i = 0; i < list.length; i++) {
        var k = String(list[i]);
        if (hasOwn(Object(obj), k)) {
          out[k] = obj[k];
        }
      }
      return out;
    }
    function omit(obj, keys) {
      var out = {};
      var drop = {};
      var list = Array.isArray(keys) ? keys : Array.prototype.slice.call(arguments, 1);
      for (var i = 0; i < list.length; i++) {
        drop[String(list[i])] = true;
      }
      for (var k in obj) {
        if (hasOwn(obj, k) && !hasOwn(drop, k)) {
          out[k] = obj[k];
        }
      }
      return out;
    }
    function merge(target) {
      var out = isPlainObject(target) ? cloneDeep(target) : {};
      for (var s = 1; s < arguments.length; s++) {
        var source = arguments[s];
        if (!isPlainObject(source)) {
          continue;
        }
        for (var k in source) {
          if (!hasOwn(source, k)) {
            continue;
          }
          if (isPlainObject(source[k]) && isPlainObject(out[k])) {
            out[k] = merge(out[k], source[k]);
          } else if (isPlainObject(source[k])) {
            out[k] = cloneDeep(source[k]);
          } else {
            out[k] = source[k];
          }
        }
      }
      return out;
    }
    function collectValues(coll) {
      if (Array.isArray(coll)) {
        return coll;
      }
      var list = [];
      for (var k in coll) {
        if (hasOwn(coll, k)) {
          list.push(coll[k]);
        }
      }
      return list;
    }
    function map(coll, fn) {
      return collectValues(coll).map(fn);
    }
    function filter(coll, fn) {
      return collectValues(coll).filter(fn);
    }
    function find(coll, fn) {
      var list = collectValues(coll);
      for (var i = 0; i < list.length; i++) {
        if (fn(list[i], i)) {
          return list[i];
        }
      }
      return undefined;
    }
    function cloneDeep(v) {
      if (Array.isArray(v)) {
        return v.map(cloneDeep);
      }
      if (isPlainObject(v)) {
        var out = {};
        for (var k in v) {
          if (hasOwn(v, k)) {
            out[k] = cloneDeep(v[k]);
          }
        }
        return out;
      }
      return v;
    }
    return {
      get: get,
      has: has,
      isEmpty: isEmpty,
      isEqual: deepEqual,
      uniq: uniq,
      flatten: flatten,
      chunk: chunk,
      pick: pick,
      omit: omit,
      merge: merge,
      map: map,
      filter: filter,
      find: find,
      keys: function (obj) {
        return Object.keys(Object(obj));
      },
      values: function (obj) {
        return Object.keys(Object(obj)).map(function (k) {
          return obj[k];
        });
      },
      cloneDeep: cloneDeep
    };
  }

  function makeUrlModule() {
    var URL_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*:)?(?:\/\/([^/?#]*))?([^?#]*)(\?[^#]*)?(#[\s\S]*)?$/;
    function parse(str) {
      var raw = String(str);
      var m = URL_RE.exec(raw);
      if (!m) {
        throw new Error('unable to parse url: ' + raw);
      }
      var protocol = m[1] || '';
      var authority = m[2] || '';
      var pathname = m[3] || '';
      var search = m[4] || '';
      var hash = m[5] || '';
      var auth = null;
      var host = authority;
      var at = authority.lastIndexOf('@');
      if (at >= 0) {
        auth = authority.slice(0, at);
        host = authority.slice(at + 1);
      }
      var hostname = host;
      var port = '';
      // Do not split IPv6 literals.
      if (host.indexOf('[') !== 0) {
        var colon = host.lastIndexOf(':');
        if (colon >= 0 && /^\d+$/.test(host.slice(colon + 1))) {
          hostname = host.slice(0, colon);
          port = host.slice(colon + 1);
        }
      }
      return {
        protocol: protocol,
        slashes: authority !== '' ? true : false,
        auth: auth,
        host: host,
        port: port,
        hostname: hostname,
        hash: hash,
        search: search,
        query: search.length > 0 ? search.slice(1) : null,
        pathname: pathname || '/',
        path: (pathname || '/') + search,
        href: raw
      };
    }
    function format(obj) {
      if (!obj || typeof obj !== 'object') {
        throw new TypeError('url.format expects an object');
      }
      if (typeof obj.href === 'string' && obj.href) {
        return obj.href;
      }
      var out = '';
      if (obj.protocol) {
        out += obj.protocol;
        if (obj.protocol.charAt(obj.protocol.length - 1) !== ':' && obj.host) {
          out += '//';
        }
      }
      if (obj.auth) {
        out += obj.auth + '@';
      }
      if (obj.host) {
        out += obj.host;
      } else if (obj.hostname) {
        out += obj.hostname;
        if (obj.port) {
          out += ':' + obj.port;
        }
      }
      out += obj.pathname || '/';
      if (obj.search) {
        out += obj.search;
      } else if (obj.query) {
        out += '?' + obj.query;
      }
      if (obj.hash) {
        out += obj.hash;
      }
      return out;
    }
    return { parse: parse, format: format, resolve: undefined, Url: { parse: parse, format: format } };
  }

  function makeQuerystring() {
    function decodePart(s) {
      try {
        return decodeURIComponent(s.replace(/\+/g, ' '));
      } catch (e) {
        return s;
      }
    }
    function parse(qs) {
      var out = {};
      var raw = String(qs == null ? '' : qs);
      if (raw.charAt(0) === '?') {
        raw = raw.slice(1);
      }
      if (!raw) {
        return out;
      }
      var pairs = raw.split('&');
      for (var i = 0; i < pairs.length; i++) {
        if (!pairs[i]) {
          continue;
        }
        var eq = pairs[i].indexOf('=');
        var key = decodePart(eq >= 0 ? pairs[i].slice(0, eq) : pairs[i]);
        var value = decodePart(eq >= 0 ? pairs[i].slice(eq + 1) : '');
        if (hasOwn(out, key)) {
          if (Array.isArray(out[key])) {
            out[key].push(value);
          } else {
            out[key] = [out[key], value];
          }
        } else {
          out[key] = value;
        }
      }
      return out;
    }
    function stringify(obj) {
      var parts = [];
      for (var k in obj) {
        if (!hasOwn(obj, k)) {
          continue;
        }
        var values = Array.isArray(obj[k]) ? obj[k] : [obj[k]];
        for (var i = 0; i < values.length; i++) {
          parts.push(encodeURIComponent(String(k)) + '=' + encodeURIComponent(values[i] == null ? '' : String(values[i])));
        }
      }
      return parts.join('&');
    }
    return { parse: parse, stringify: stringify, escape: encodeURIComponent, unescape: decodePart };
  }

  function makeBuffer() {
    function BufferLike(bytes) {
      this.data = bytes;
      this.length = bytes.length;
    }
    BufferLike.prototype.toString = function (enc) {
      var which = (enc || 'utf8').toLowerCase();
      if (which === 'utf8' || which === 'utf-8') {
        return utf8Decode(this.data);
      }
      if (which === 'base64') {
        return bytesToBase64(this.data);
      }
      if (which === 'hex') {
        return bytesToHex(this.data);
      }
      if (which === 'latin1' || which === 'binary' || which === 'ascii') {
        var out = '';
        for (var i = 0; i < this.data.length; i++) {
          out += String.fromCharCode(this.data[i]);
        }
        return out;
      }
      throw new TypeError('unsupported buffer encoding: ' + enc);
    };
    BufferLike.prototype.toJSON = function () {
      return { type: 'Buffer', data: this.data };
    };
    function from(input, enc) {
      if (typeof input === 'string') {
        var which = (enc || 'utf8').toLowerCase();
        if (which === 'utf8' || which === 'utf-8') {
          return new BufferLike(utf8Encode(input));
        }
        if (which === 'base64') {
          return new BufferLike(base64ToBytes(input));
        }
        if (which === 'hex') {
          return new BufferLike(hexToBytes(input));
        }
        if (which === 'latin1' || which === 'binary' || which === 'ascii') {
          var bytes = [];
          for (var i = 0; i < input.length; i++) {
            bytes.push(input.charCodeAt(i) & 255);
          }
          return new BufferLike(bytes);
        }
        throw new TypeError('unsupported buffer encoding: ' + enc);
      }
      if (Array.isArray(input)) {
        return new BufferLike(input.map(function (b) {
          return Number(b) & 255;
        }));
      }
      if (input instanceof BufferLike) {
        return new BufferLike(input.data.slice());
      }
      throw new TypeError('Buffer.from expects a string or array');
    }
    BufferLike.from = from;
    BufferLike.isBuffer = function (v) {
      return v instanceof BufferLike;
    };
    return { Buffer: BufferLike, default: { Buffer: BufferLike } };
  }

  function makeAjv() {
    function checkType(schema, data, path, errors) {
      var t = schema.type;
      if (t === undefined) {
        return true;
      }
      var actual;
      if (data === null) {
        actual = 'null';
      } else if (Array.isArray(data)) {
        actual = 'array';
      } else if (typeof data === 'number') {
        actual = t === 'integer' ? (Number.isInteger(data) ? 'integer' : 'number') : 'number';
      } else {
        actual = typeof data;
      }
      if (actual !== t) {
        errors.push({ keyword: 'type', instancePath: path, message: 'must be ' + t + ' (got ' + actual + ')' });
        return false;
      }
      return true;
    }
    function validateSchema(schema, data, path) {
      var errors = [];
      if (!schema || typeof schema !== 'object') {
        return errors;
      }
      if (!checkType(schema, data, path, errors)) {
        return errors;
      }
      if (schema.enum) {
        var matched = false;
        for (var i = 0; i < schema.enum.length; i++) {
          if (deepEqual(schema.enum[i], data)) {
            matched = true;
            break;
          }
        }
        if (!matched) {
          errors.push({ keyword: 'enum', instancePath: path, message: 'must be one of ' + JSON.stringify(schema.enum) });
        }
      }
      if (Array.isArray(schema.required) && isPlainObject(data)) {
        for (var r = 0; r < schema.required.length; r++) {
          if (!hasOwn(data, String(schema.required[r]))) {
            errors.push({ keyword: 'required', instancePath: path, message: "must have required property '" + schema.required[r] + "'" });
          }
        }
      }
      if (isPlainObject(schema.properties) && isPlainObject(data)) {
        for (var key in schema.properties) {
          if (hasOwn(data, key)) {
            var sub = validateSchema(schema.properties[key], data[key], path ? path + '.' + key : '/' + key);
            for (var e = 0; e < sub.length; e++) {
              errors.push(sub[e]);
            }
          }
        }
      }
      if (schema.items !== undefined && Array.isArray(data)) {
        for (var idx = 0; idx < data.length; idx++) {
          var itemErrors = validateSchema(schema.items, data[idx], path + '/' + idx);
          for (var ie = 0; ie < itemErrors.length; ie++) {
            errors.push(itemErrors[ie]);
          }
        }
      }
      return errors;
    }
    function Ajv(opts) {
      this.opts = opts || {};
      this.errors = null;
    }
    Ajv.prototype.compile = function (schema) {
      var self = this;
      return function (data) {
        self.errors = validateSchema(schema, data, '');
        return self.errors.length === 0;
      };
    };
    Ajv.prototype.validate = function (schema, data) {
      this.errors = validateSchema(schema, data, '');
      return this.errors.length === 0;
    };
    // CommonJS shape: `const Ajv = require("ajv")` yields the class itself.
    Ajv.default = Ajv;
    Ajv.Ajv = Ajv;
    return Ajv;
  }

  function makeXml2js() {
    var TEXT_KEY = '__qdx_text__';
    function parseXml(xml) {
      var text = String(xml == null ? '' : xml)
        .replace(/<\?[\s\S]*?\?>/g, '')
        .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, function (_m, inner) {
          return '\u0001' + inner + '\u0002';
        })
        .replace(/<!--[\s\S]*?-->/g, '')
        .replace(/<!DOCTYPE[\s\S]*>/g, '');
      var tagRe = /<\s*(\/?)\s*([A-Za-z_][\w.:-]*)((?:\s+[\w.:-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)\s*>|([^<]+)/g;
      var root = {};
      var stack = [root];
      var m;
      while ((m = tagRe.exec(text)) !== null) {
        if (m[5] !== undefined) {
          var content = m[5].replace(/\u0001/g, '').replace(/\u0002/g, '').trim();
          if (content) {
            var cur = stack[stack.length - 1];
            cur[TEXT_KEY] = (cur[TEXT_KEY] || '') + content;
          }
          continue;
        }
        var closing = m[1] === '/';
        var name = m[2];
        var selfClosing = m[4] === '/';
        if (closing) {
          // Pop back to the matching open tag (never pop the synthetic root).
          for (var i = stack.length - 1; i > 0; i--) {
            if (stack[i][TEXT_KEY + '__name'] === name) {
              stack.length = i;
              break;
            }
          }
          continue;
        }
        var parent = stack[stack.length - 1];
        var child = {};
        child[TEXT_KEY + '__name'] = name;
        if (hasOwn(parent, name)) {
          if (!Array.isArray(parent[name])) {
            parent[name] = [parent[name]];
          }
          parent[name].push(child);
        } else {
          parent[name] = child;
        }
        if (!selfClosing) {
          stack.push(child);
        }
      }
      return finalize(root);
    }
    function finalize(value) {
      if (Array.isArray(value)) {
        for (var i = 0; i < value.length; i++) {
          value[i] = finalize(value[i]);
        }
        return value;
      }
      if (value === null || typeof value !== 'object') {
        return value;
      }
      var keys = Object.keys(value);
      var text = hasOwn(value, TEXT_KEY) ? value[TEXT_KEY] : null;
      var childCount = 0;
      for (var k = 0; k < keys.length; k++) {
        var key = keys[k];
        if (key === TEXT_KEY || key === TEXT_KEY + '__name') {
          continue;
        }
        childCount++;
        value[key] = finalize(value[key]);
      }
      delete value[TEXT_KEY];
      delete value[TEXT_KEY + '__name'];
      if (childCount === 0) {
        return text === null ? '' : text;
      }
      return value;
    }
    function parseString(xml, cb) {
      if (typeof cb !== 'function') {
        throw new TypeError('xml2js.parseString expects a callback');
      }
      try {
        cb(null, parseXml(xml));
      } catch (e) {
        cb(e, null);
      }
    }
    return { parseString: parseString, default: { parseString: parseString } };
  }

  var moduleCache = {};
  globalThis.require = function (name) {
    if (typeof name !== 'string') {
      throw new TypeError('require expects a module name string');
    }
    if (hasOwn(moduleCache, name)) {
      return moduleCache[name];
    }
    var mod;
    switch (name) {
      case 'crypto-js':
        mod = makeCryptoJs();
        break;
      case 'chai':
        mod = {
          expect: function (v) {
            return new Assertion(v);
          },
          assert: function (cond, message) {
            if (!cond) {
              throw new Error(message || 'assertion failed');
            }
          }
        };
        break;
      case 'uuid':
        mod = { v4: function () { return globalThis.__qdx_uuid(); }, default: { v4: function () { return globalThis.__qdx_uuid(); } } };
        break;
      case 'lodash':
        mod = makeLodash();
        break;
      case 'url':
        mod = makeUrlModule();
        break;
      case 'querystring':
        mod = makeQuerystring();
        break;
      case 'buffer':
        mod = makeBuffer();
        break;
      case 'ajv':
        mod = makeAjv();
        break;
      case 'xml2js':
        mod = makeXml2js();
        break;
      default:
        throw new Error("module '" + name + "' is not available in the qdx script sandbox");
    }
    moduleCache[name] = mod;
    return mod;
  };

  // ---------------------------------------------------------------------------
  // Assemble `pm`
  // ---------------------------------------------------------------------------

  var isPostResponse = boot.phase === 'test';

  var responseCookieRows = [];
  if (boot.response && Array.isArray(boot.response.cookies)) {
    responseCookieRows = boot.response.cookies.map(normalizeCookieRow);
  }

  var pm = {
    info: {
      requestName: String(boot.requestName == null ? '' : boot.requestName),
      requestId: String(boot.requestId == null ? '' : boot.requestId),
      eventName: isPostResponse ? 'test' : 'prerequest',
      iteration: boot.iteration,
      iterationCount: boot.iterationCount
    },
    environment: makeScope('environment', false),
    collectionVariables: makeScope('collectionVariables', false),
    globals: makeScope('globals', false),
    iterationData: makeScope('iterationData', true),
    variables: variablesScope,
    request: requestObj,
    cookies: makeCookieBag(responseCookieRows),
    test: pmTest,
    expect: function (v) {
      return new Assertion(v);
    },
    sendRequest: pmSendRequest,
    execution: {
      setNextRequest: setNextRequest,
      skipRequest: function () {
        setNextRequest(null);
      }
    }
  };

  if (isPostResponse && boot.response && typeof boot.response === 'object') {
    var r = boot.response;
    var responseHeaderRows = (r.headers || []).map(normalizeHeaderRow);
    var responseHeaderBag = makeHeaderBag(responseHeaderRows, function () {});
    var parsedJson = null;
    var jsonParsed = false;
    var responseObject = {
      code: typeof r.code === 'number' ? r.code : 0,
      status: String(r.status == null ? '' : r.status),
      responseTime: typeof r.responseTime === 'number' ? r.responseTime : 0,
      responseSize: typeof r.responseSize === 'number' ? r.responseSize : 0,
      headers: responseHeaderBag,
      cookies: makeCookieBag(responseCookieRows),
      text: function () {
        return String(r.body == null ? '' : r.body);
      },
      json: function () {
        if (!jsonParsed) {
          parsedJson = JSON.parse(responseObject.text());
          jsonParsed = true;
        }
        return parsedJson;
      }
    };
    Object.defineProperty(responseObject, 'to', {
      get: function () {
        return new Assertion(responseObject);
      }
    });
    pm.response = responseObject;
  }

  globalThis.pm = pm;

  globalThis.postman = {
    setNextRequest: setNextRequest,
    setEnvironmentVariable: function (k, v) {
      pm.environment.set(k, v);
    },
    getEnvironmentVariable: function (k) {
      return pm.environment.get(k);
    },
    clearEnvironmentVariable: function (k) {
      pm.environment.unset(k);
    },
    setGlobalVariable: function (k, v) {
      pm.globals.set(k, v);
    },
    getGlobalVariable: function (k) {
      return pm.globals.get(k);
    },
    clearGlobalVariable: function (k) {
      pm.globals.unset(k);
    }
  };

  // ---------------------------------------------------------------------------
  // Result collection
  // ---------------------------------------------------------------------------

  globalThis.__qdx_collect_result = function () {
    return {
      scopes: {
        local: state.scopes.local,
        environment: state.scopes.environment,
        collectionVariables: state.scopes.collectionVariables,
        globals: state.scopes.globals
      },
      request: {
        method: reqMethod,
        url: reqUrl,
        headers: headerRows,
        body: { mode: bodyMode, raw: bodyRaw }
      },
      requestTouched: state.requestTouched,
      tests: state.tests,
      nextRequest: state.nextRequest
    };
  };

  try {
    Object.defineProperty(globalThis, '__qdx_collect_result', { writable: false });
  } catch (e) {
    // non-fatal: the collector stays reachable even if it cannot be frozen
  }
})();
