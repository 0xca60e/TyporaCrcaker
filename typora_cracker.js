#!/usr/bin/env node
'use strict';

// typora_cracker.js — all-in-one Typora app.asar tool (decrypt / patch / repack / one-shot crack)
//
// See --help for commands and options. Implementation notes:
//   - the version comes from the asar's package.json and can be overridden with --version;
//   - PROFILES groups versions by key / layout / patch mode; segments with identical fields share one regex;
//   - 1.2.x-1.9.x: decrypt atom.js, then apply two structure-based patches (watermark block, startL flag),
//     keeping byte length exact instead of hard-coding per-version padding;
//   - 1.10.x-1.14.x: business code is V8 bytecode, so inject a loader hook into launch.dist.js;
//   - unknown versions fall back to the built-in key table, main.node extraction and --key, then verify the plaintext,
//     so garbage is never treated as success; --rules adds version profiles without editing this script.
//
// Uses Node.js built-in modules only.

const fs = require('fs');
const path = require('path');
const os = require('os');
const crypto = require('crypto');

// ---------------------------------------------------------------------------
// 0. Constants and configuration (patch rules / launch hook template / PROFILES)
// ---------------------------------------------------------------------------

const DEFAULT_PREFIX = 'module.exports= ';

// Adaptive patch (atom.js in 1.2.x-1.9.x)
// ============================================================================
// Only two spots change; both are located structurally, with the class variable, function names and DOM insertion style read from the source,
// so the rules work across versions:
//   1) UNREGISTERED watermark block: if(!document.querySelector(".${var}")){ ...inject watermark... }
//   2) startL: force the hasL flag to true before console.log("[watch L]"),f(e),await g()
//
// Both keep byte length exact:
//   1) the watermark block becomes an equal-length run of spaces;
//   2) after inserting "flag=true," in startL, shorten the debug log text; if still too long, drop the first log,
//      then pad with spaces.
// The repacked ciphertext keeps its length and offsets, so per-version padding constants are unnecessary.

// --- 1) UNREGISTERED watermark block ------------------------------------------

// Watermark block head: if(!document.querySelector(".${VAR}")){
const WATERMARK_HEAD_RE = /if\s*\(\s*!\s*document\s*\.\s*querySelector\s*\(\s*(["'])\.\$\{([A-Za-z_$][\w$]*)\}\1\s*\)\s*\)\s*\{/g;

// Actual DOM call that injects the watermark into the page
const WATERMARK_INSERT_RE = /document\s*\.\s*body\s*\.\s*(?:insertBefore|appendChild|append|prepend|insertAdjacentElement|insertAdjacentHTML)\s*\(/;

// With one of these characters before it, '/' is more likely a regex literal than division
const REGEX_ALLOWED_PREV = new Set(['(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^', '']);

function prevSignificantChar(src, i) {
  for (let k = i - 1; k >= 0; k--) {
    if (!/\s/.test(src[k])) return src[k];
  }
  return '';
}

// Skip a string/template literal and return the index of its closing quote
function skipQuoted(src, i) {
  const quote = src[i];
  for (let k = i + 1; k < src.length; k++) {
    const ch = src[k];
    if (ch === '\\') { k++; continue; }
    if (ch === quote) return k;
    if (quote === '`' && ch === '$' && src[k + 1] === '{') {
      const end = matchBrace(src, k + 1);
      if (end < 0) return src.length - 1;
      k = end;
    }
  }
  return src.length - 1;
}

// Skip a regex literal; return the original index when it does not look like one
function skipRegex(src, i) {
  let inClass = false;
  for (let k = i + 1; k < src.length; k++) {
    const ch = src[k];
    if (ch === '\\') { k++; continue; }
    if (ch === '[') inClass = true;
    else if (ch === ']') inClass = false;
    else if (ch === '/' && !inClass) return k;
    else if (ch === '\n') return i;
  }
  return i;
}

// Balance braces starting at open (index of '{') and return the matching '}'; -1 on failure
function matchBrace(src, open) {
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    const ch = src[i];
    if (ch === '"' || ch === "'" || ch === '`') { i = skipQuoted(src, i); continue; }
    if (ch === '/' && src[i + 1] === '/') {
      const nl = src.indexOf('\n', i + 2);
      if (nl < 0) return -1;
      i = nl;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      if (end < 0) return -1;
      i = end + 1;
      continue;
    }
    if (ch === '/' && REGEX_ALLOWED_PREV.has(prevSignificantChar(src, i))) { i = skipRegex(src, i); continue; }
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

// Find the [start, end) spans of all UNREGISTERED watermark blocks
function findWatermarkSpans(src) {
  const spans = [];
  WATERMARK_HEAD_RE.lastIndex = 0;
  let m;
  while ((m = WATERMARK_HEAD_RE.exec(src))) {
    const start = m.index;
    const open = start + m[0].length - 1;
    const close = matchBrace(src, open);
    if (close < 0) continue;
    const block = src.slice(start, close + 1);
    if (!WATERMARK_INSERT_RE.test(block)) continue;
    spans.push({ start, end: close + 1 });
    WATERMARK_HEAD_RE.lastIndex = close + 1;
  }
  return spans;
}

// Replace each watermark block with an equal-length run of spaces (byte length unchanged)
function blankWatermarkBlocks(src) {
  const spans = findWatermarkSpans(src);
  if (!spans.length) return { out: src, count: 0 };
  let out = '';
  let last = 0;
  for (const s of spans) {
    // A space is one byte, so padding by byte count keeps the length even when the block has non-ASCII characters
    out += src.slice(last, s.start) + ' '.repeat(Buffer.byteLength(src.slice(s.start, s.end), 'utf8'));
    last = s.end;
  }
  out += src.slice(last);
  return {
    out,
    count: spans.length,
    at: spans[0].start,
    matched: Buffer.byteLength(src.slice(spans[0].start, spans[0].end), 'utf8'),
  };
}

// --- 2) startL: force hasL=true ------------------------------------------------

// The startL statement:
//   console.log("[watch L]"),f(e),await g(),console.log("[watch L] hasL: "+flag)
// The variable names f / g / flag all come from the source, so this works across versions.
const STARTL_RE = /(console\s*\.\s*log\s*\(\s*"\[watch L\]"\s*\)\s*,\s*)([A-Za-z_$][\w$]*\s*\(\s*[^()]*\s*\)\s*,\s*)(await\s+[A-Za-z_$][\w$]*\s*\(\s*\)\s*,\s*)(console\s*\.\s*log\s*\(\s*)("\s*\[watch L\][^"]*hasL[^"]*")(\s*\+\s*([A-Za-z_$][\w$]*)\s*\))/;

// Build a replacement with the same byte length as the match: insert "flag=true,", shorten the log text, pad with spaces
function buildStartLReplacement(m) {
  const [full, log1, call, awaitPart, log2Open, , tail, flag] = m;
  const assign = flag + '=true,';
  const variants = [
    log1 + call + assign + awaitPart + log2Open + '"hasL: "' + tail,
    log1 + call + assign + awaitPart + log2Open + '""' + tail,
    call + assign + awaitPart + log2Open + '"hasL: "' + tail,
    call + assign + awaitPart + log2Open + '""' + tail,
  ];
  const fullBytes = Buffer.byteLength(full, 'utf8');
  const core = variants.find((v) => Buffer.byteLength(v, 'utf8') <= fullBytes)
    || variants[variants.length - 1];
  const pad = fullBytes - Buffer.byteLength(core, 'utf8');
  return pad > 0 ? core + ' '.repeat(pad) : core;
}

// Force-assign the hasL flag inside startL (byte length unchanged)
function forceStartLFlag(src) {
  const re = new RegExp(STARTL_RE.source, 'g');
  let out = '';
  let last = 0;
  let count = 0;
  let firstAt = -1;
  let firstLen = 0;
  let m;
  while ((m = re.exec(src))) {
    const full = m[0];
    if (firstAt < 0) { firstAt = m.index; firstLen = Buffer.byteLength(full, 'utf8'); }
    out += src.slice(last, m.index) + buildStartLReplacement(m);
    last = m.index + full.length;
    count++;
    re.lastIndex = last;
  }
  if (!count) return { out: src, count: 0 };
  out += src.slice(last);
  return { out, count, at: firstAt, matched: firstLen };
}

function escapeRe(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Whether the startL flag is already forced ("call(),flag=true,await" and "flag=true,await" both count)
function isStartLFlagForced(src) {
  const m = /"[^"]*hasL[^"]*"\s*\+\s*([A-Za-z_$][\w$]*)/.exec(src);
  if (!m) return false;
  const flag = escapeRe(m[1]);
  const re = new RegExp(
    '(?:[A-Za-z_$][\\w$]*\\s*\\(\\s*[^()]*\\s*\\)\\s*,\\s*)?'
    + flag + '\\s*=\\s*(?:true|!0)\\s*,\\s*await\\b',
  );
  return re.test(src);
}

// Patch sets (values for --patch-set)
//   auto     1.2.x-1.9.x: structure-driven, length-preserving; only the watermark block and startL change
//   generic  0.9.x-1.0.x / unknown versions: heuristic license-return patches; watermark and startL may fail
// 1.10.x+ has no atom.js text to patch; use launch for the loader hook (see LAUNCH_PATCH_SET).
//
// A rule takes one of two shapes:
//   apply(src) -> { out, count, at?, matched? }   custom replacement; count 0 means no match
//   done(src)                                     idempotency check (already patched / structure absent)
//   re + to (+ all)                               regex replacement (used by generic)
const PATCH_SETS = {
  auto: [
    {
      name: 'blank UNREGISTERED watermark block (length-preserving)',
      apply: blankWatermarkBlocks,
      done: (src) => findWatermarkSpans(src).length === 0,
    },
    {
      name: 'force hasL=true in startL (length-preserving)',
      apply: forceStartLFlag,
      done: isStartLFlagForced,
    },
  ],
  generic: [
    {
      name: 'force getHasLicense to true',
      re: /(getHasLicense\s*[:=]\s*\(\s*\)\s*=>\s*)([A-Za-z_$][\w$]*)/g,
      to: '$1!0',
      all: true,
      done: (src) => /getHasLicense\s*[:=]\s*\(\s*\)\s*=>\s*!0/.test(src),
    },
    {
      name: 'force cannotContinueUse to false',
      re: /(cannotContinueUse\s*[:=]\s*function\s*\(\s*\)\s*\{\s*return\s+)[^;}]+/g,
      to: '$1!1',
      all: true,
      done: (src) => /cannotContinueUse\s*[:=]\s*function\s*\(\s*\)\s*\{\s*return\s+!1\s*\}/.test(src),
    },
    {
      name: 'blank UNREGISTERED watermark block (length-preserving, optional)',
      apply: blankWatermarkBlocks,
      optional: true,
      done: (src) => findWatermarkSpans(src).length === 0,
    },
    {
      name: 'force hasL=true in startL (length-preserving, optional)',
      apply: forceStartLFlag,
      optional: true,
      done: isStartLFlagForced,
    },
  ],
};

// 1.10.x-1.14.x: business code is V8 bytecode (atom.compiled.dist.jsc); atom.js no longer exists.
// Instead, a loader hook is injected into launch.dist.js to take over license checks at runtime;
// __PRISTINE_BASE64__ is replaced with the original launch.dist.js bytes (base64) for the in-jsc self-check.
const LAUNCH_PATCH_SET = 'launch';
function isLaunchPatchSet(value) {
  return String(value || '').toLowerCase() === LAUNCH_PATCH_SET;
}
const LOADER_HOOK_TEMPLATE = String.raw`(() => {
// Loader hook for Typora 1.10.x-1.14.x.
// Injected as an IIFE into launch.dist.js; __PRISTINE_BASE64__ becomes the original loader's base64:
// keeps the loader self-check intact, captures the app fingerprint, and serves an in-memory license store plus fake license responses.

const fs = require("fs");
const fsp = require("fs/promises");
const path = require("path");
const crypto = require("crypto");
const Module = require("module");

const PRISTINE_LAUNCH = Buffer.from("__PRISTINE_BASE64__", "base64");

// Return the pristine loader bytes to the in-jsc self-check.
const originalReadFile = fsp.readFile;
fsp.readFile = async function (file, options) {
  const name = String(file).replace(/\\/g, "/");
  if (name.endsWith("/launch.dist.js")) {
    if (options === undefined || options === null) return Buffer.from(PRISTINE_LAUNCH);
    const encoding = typeof options === "string" ? options : (options.encoding || "utf8");
    return Buffer.from(PRISTINE_LAUNCH).toString(encoding);
  }
  return originalReadFile.call(this, file, options);
};

// Capture sha256(<machine-id> + "typora") -> base64[0:10] from the app itself.
let fingerprint = "";
const originalCreateHash = crypto.createHash;
crypto.createHash = function (algorithm, options) {
  const hash = originalCreateHash(algorithm, options);
  if (algorithm !== "sha256") return hash;
  let strings = [];
  const originalUpdate = hash.update;
  hash.update = function (data, encoding) {
    if (typeof data === "string") {
      strings.push(data);
      if (data.endsWith("typora")) {
        try {
          const capture = originalCreateHash("sha256");
          for (const part of strings) capture.update(part);
          fingerprint = capture.digest("base64").slice(0, 10).replace(/[\/=+-]/g, "a");
          strings = [];
        } catch (e) {}
      }
    }
    return originalUpdate.call(this, data, encoding);
  };
  return hash;
};

// Pass valid RSA decryptions through; synthesize a license only on failure.
const fakeLicense = () => Buffer.from(JSON.stringify({
  deviceId: "0MA-",
  fingerprint,
  email: "LiFe1yu@qingfeng.0nline",
  license: "123456-789ABC-DEFEDC-BA9876",
  version: process.platform.replace(/\d+/g, "") + "|" + require("electron").app.getVersion(),
  date: Date.now(),
  type: ""
}), "utf8");
const originalPublicDecrypt = crypto.publicDecrypt;
function patchedPublicDecrypt(key, buffer) {
  const oaepLabel = null; // keeps the 1.10.x decrypt() toString() gate happy
  try {
    return originalPublicDecrypt(key, buffer);
  } catch (e) {
    return fakeLicense();
  }
}
patchedPublicDecrypt.toString = () => "/* oaepLabel */ " + originalPublicDecrypt.toString();
crypto.publicDecrypt = patchedPublicDecrypt;

// Seed the Linux license database.  Linux does not use the registry: the
// license blob lives in a JSON database named after the machine fingerprint
// (<userData>/<sha256(machineId + "typora")[0:10]>), read once at startup.
// Pre-filling it with the same marker the Windows hook serves makes the Linux
// build follow the same renewal path instead of the expired-trial path.
function seedLinuxLicenseStore() {
  if (process.platform !== "linux") return;
  try {
    const userData = require("electron").app.getPath("userData");
    const machineId = ["/etc/machine-id", "/var/lib/dbus/machine-id"]
      .map((file) => {
        try { return fs.readFileSync(file, "utf8").trim(); } catch (e) { return ""; }
      })
      .find((value) => value);
    if (!machineId) return;
    const name = crypto.createHash("sha256").update(machineId + "typora").digest("base64")
      .slice(0, 10).replace(/[\/=+-]/g, "a");
    const dbPath = path.join(userData, name);
    let state = {};
    try {
      const raw = fs.readFileSync(dbPath, "utf8").trim();
      if (raw) state = JSON.parse(Buffer.from(raw, "hex").toString("utf8"));
    } catch (e) {}
    const today = new Date().toLocaleDateString("en-US");
    state.SLicense = "VENfUkVTRUFSQhfTUFSS0VS#0#" + today;
    state.IDate = today;
    fs.writeFileSync(dbPath, Buffer.from(JSON.stringify(state), "utf8").toString("hex"));
  } catch (e) {}
}

seedLinuxLicenseStore();

// Replace native-reg with an in-memory store and fake the license network.
const originalLoad = Module._load;
Module._load = function (request) {
  if (request === "native-reg") {
    const today = new Date().toLocaleDateString("en-US");
    const store = { SLicense: "VENfUkVTRUFSQ0hfTUFSS0VS#0#" + today, IDate: today };
    return {
      HKCU: 0x80000001,
      HKEY: { CURRENT_USER: 0x80000001, LOCAL_MACHINE: 0x80000002 },
      Access: { READ: 0x20019, WRITE: 0x20006, WOW64_64KEY: 0x100 },
      openKey: () => ({}),
      createKey: () => ({}),
      getValue: (_key, _name, value) => store[value] || "",
      setValueSZ: (_key, name, value) => { store[name] = value; },
      closeKey: () => {},
    };
  }
  if (request === "electron-fetch") {
    const fakeFetch = async function (url) {
      const target = String(url);
      let body = { success: true, code: 0, msg: fakeLicense().toString("base64") };
      if (target.indexOf("/api/client/renew") >= 0) body = { success: true, msg: fakeLicense().toString("base64") };
      else if (target.indexOf("/api/client/deactivate") >= 0) body = { success: true };
      else if (target.indexOf("releases") >= 0) body = { name: "typora", version: require("electron").app.getVersion() };
      return { ok: true, status: 200, headers: { get: () => null }, json: async () => body, text: async () => JSON.stringify(body) };
    };
    fakeFetch.default = fakeFetch;
    fakeFetch.__esModule = true;
    return fakeFetch;
  }
  return originalLoad.apply(this, arguments);
};

// Dev builds carry a build-date expiry gate that pops "This dev version of Typora
// is expired, please download and install a newer version."  Typora derives that
// gate from app.getVersion() containing "-dev", so report the release-style version
// while the packaged package.json keeps its original "-dev" label.
try {
  const electronApp = require("electron").app;
  const realGetVersion = electronApp.getVersion.bind(electronApp);
  electronApp.getVersion = () => String(realGetVersion()).replace(/-dev$/, "");
} catch (e) {}

})();`;

// Version profile table: match is a regex tested against the version; the first hit wins.
//   key        AES key (absent means main.node / --key only)
//   layout     data layout (absent means infer from ciphertext length)
//   patchSet   patch set name, defaults to auto (structure-driven patch for 1.2.x-1.9.x)
//   patchMode  'launch' means no atom.js text to patch; inject a loader hook into launch.dist.js instead
//
// Segments with identical fields share one regex; a new version needs no entry if its key/layout fits an existing segment.
const PROFILES = [
  {
    id: '0.9.x-1.0.x',
    match: /^(0\.(9|10)|1\.0)\./,
    key: '4EE1B382949A024B802F52B4B4FE57F1BEF40853109256E2C20DECA3DD8DD56D',
    layout: 'trailingByte',
    patchSet: 'generic',
  },
  {
    id: '1.2.x',
    match: /^1\.2\./,
    key: 'b85550ccd7609c9f26dc7d31fda2e3607e1183251eaac2150491fdc13f812159',
    layout: 'derivedWhole',
  },
  {
    id: '1.3.x',
    match: /^1\.3\./,
    key: '7818b77e5fb14d40521143e2ac5a15c17a48970041431ff76e6ea7d57c6694a1',
    layout: 'trailingByte',
  },
  {
    id: '1.4.x-1.6.x',
    match: /^1\.[456]\./,
    key: '419b1f742502f7214fb1675ef16aebc718343d8a07ee5ec9f6d88f3a9e5fec25',
    layout: 'trailingByte',
  },
  {
    id: '1.7.x-1.9.x',
    match: /^1\.[789]\./,
    key: '0d8e841eb83ac8106208f45770bc39b9d8b8ab60b2fb4613284fb497b68b0c6a',
    layout: 'trailingByte',
  },
  // From 1.10.x there is no encrypted atom.js: business code is compiled to atom.compiled.dist.jsc (V8 bytecode),
  // so there is no key/layout to decrypt and no atom to patch in place.
  {
    id: '1.10.x-1.14.x',
    match: /^1\.1[0-4]\./,
    patchMode: 'launch',
  },
];

// ---------------------------------------------------------------------------
// 1. Utilities
// ---------------------------------------------------------------------------

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function log(label, value) {
  if (value === undefined) console.log(label);
  else console.log(String(label).padEnd(22) + value);
}

function printableRatio(buf) {
  if (!buf.length) return 0;
  let n = 0;
  for (const x of buf) {
    if (x === 9 || x === 10 || x === 13 || (x >= 32 && x < 127)) n++;
  }
  return n / buf.length;
}

function readMaybe(p) {
  try { return fs.readFileSync(p); } catch (_) { return null; }
}

function readJsonSafe(p) {
  try { return JSON.parse(fs.readFileSync(p, 'utf8')); } catch (_) { return null; }
}

function ensureDir(p) {
  const d = path.dirname(p);
  if (d && !fs.existsSync(d)) fs.mkdirSync(d, { recursive: true });
}

function formatDelta(n) {
  return (n >= 0 ? '+' : '') + n;
}

// Fixed prefix of a plaintext atom.js (ciphertext is Base64 and will not match)
const PLAIN_ATOM_MAGIC = 'module.exports';

function isPlainAtom(buf) {
  return buf.subarray(0, PLAIN_ATOM_MAGIC.length).toString('latin1') === PLAIN_ATOM_MAGIC;
}

// Known plaintext of the first block, default "module.exports= " (16 bytes)
function makePrefix16(opts) {
  const buf = Buffer.alloc(16, 0x20);
  Buffer.from(opts.prefix || DEFAULT_PREFIX, 'latin1').copy(buf, 0, 0, 16);
  return buf;
}

// Print a byte count and sha256 in the "=== Result ===" style
function printBytes(title, buf) {
  console.log(title);
  log('Bytes', buf.length);
  log('sha256', sha256(buf));
}

// Write the asar output and print the shared output block
function finishAsar(dest, buf, doneMessage) {
  ensureDir(dest);
  fs.writeFileSync(dest, buf);
  console.log('\n=== Output ===');
  log('File', dest);
  log('Size', buf.length);
  log('sha256', sha256(buf));
  console.log('\n' + doneMessage);
}

// ---------------------------------------------------------------------------
// 2. asar container
// ---------------------------------------------------------------------------

function parseAsar(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 16) throw new Error('file too small to be an asar');
  const headerBufLen = buf.readUInt32LE(4);        // = 4 + payloadLen
  const jsonLen = buf.readUInt32LE(12);
  if (buf.readUInt32LE(0) !== 4 || jsonLen <= 0 || 16 + jsonLen > buf.length) {
    throw new Error('invalid asar header (not a Pickle container)');
  }
  const header = JSON.parse(buf.subarray(16, 16 + jsonLen).toString('utf8'));
  return { buf, header, dataStart: 8 + headerBufLen, headerBufLen, jsonLen };
}

function collectEntries(header) {
  const out = [];
  (function walk(node, prefix) {
    for (const name of Object.keys(node.files || {})) {
      const child = node.files[name];
      const p = prefix + name;
      if (child.files) { walk(child, p + '/'); continue; }
      out.push({ path: p, node: child });
    }
  })(header, '');
  return out;
}

function readEntry(asar, node) {
  if (node.unpacked) return null;
  const start = asar.dataStart + Number(node.offset);
  return asar.buf.subarray(start, start + node.size);
}

// Look up an entry by path (nested paths supported); null when absent
function findEntry(asar, want) {
  const list = collectEntries(asar.header);
  return list.find((e) => e.path === want) || list.find((e) => e.path.endsWith('/' + want)) || null;
}

function entryBuffer(asar, want) {
  const e = findEntry(asar, want);
  if (!e) throw new Error('entry not found in asar: ' + want);
  if (e.node.unpacked) throw new Error('entry is unpacked; read it from disk instead: ' + e.path);
  return readEntry(asar, e.node);
}

// V8 bytecode entry inside the asar (1.10.x+)
function findJscEntry(asar) {
  return collectEntries(asar.header).find(
    (e) => !e.node.unpacked && /\.(?:jsc|cjsc)$/i.test(e.path),
  ) || null;
}

// atom.js inside the asar is a single-line Base64 text
function b64decode(buf) {
  return Buffer.from(buf.toString('latin1').replace(/\s+/g, ''), 'base64');
}

// Rebuild the asar: lay out the data area in original offset order, update size/offset and integrity.
//   storedOf(path, orig)   bytes written to the data area
//   logicalOf(path, orig)  "logical" content for integrity (plaintext for atom.js)
//   updateIntegrity        whether to update integrity
function rebuildAsar(asar, opts) {
  const header = JSON.parse(JSON.stringify(asar.header)); // do not mutate the original
  const entries = collectEntries(header).filter((e) => !e.node.unpacked);
  const order = entries.slice().sort((a, b) => Number(a.node.offset) - Number(b.node.offset));

  const originals = new Map();
  for (const e of entries) originals.set(e.path, readEntry(asar, e.node));

  const offsetIsString = order.length > 0 && typeof order[0].node.offset === 'string';
  const chunks = [];
  let cursor = 0;

  for (const e of order) {
    const stored = opts.storedOf(e.path, originals.get(e.path));
    e.node.size = stored.length;
    e.node.offset = offsetIsString ? String(cursor) : cursor;
    chunks.push(stored);
    cursor += stored.length;
  }

  if (opts.updateIntegrity) {
    for (const e of order) {
      const it = e.node.integrity;
      if (!it) continue;
      if (Array.isArray(it.blocks) && it.blocks.length > 1) {
        console.warn('[!] skipping multi-block integrity: ' + e.path + ' (' + it.blocks.length + ' blocks)');
        continue;
      }
      const logical = opts.logicalOf(e.path, originals.get(e.path));
      if (!logical) continue;
      it.hash = sha256(logical);
      it.blocks = [it.hash];
    }
  }

  const data = Buffer.concat(chunks);
  const json = Buffer.from(JSON.stringify(header), 'utf8');
  const pad = (4 - (json.length % 4)) % 4;
  const payloadLen = 4 + json.length + pad;
  const headerBufLen = 4 + payloadLen;

  const out = Buffer.alloc(8 + headerBufLen + data.length);
  out.writeUInt32LE(4, 0);
  out.writeUInt32LE(headerBufLen, 4);
  out.writeUInt32LE(payloadLen, 8);
  out.writeUInt32LE(json.length, 12);
  json.copy(out, 16);
  data.copy(out, 8 + headerBufLen);
  return out;
}

// ---------------------------------------------------------------------------
// 3. Encryption / decryption
// ---------------------------------------------------------------------------

function aesAlgo(key) {
  return 'aes-' + key.length * 8 + '-cbc';
}

function ecbDecryptBlock(key, block) {
  const d = crypto.createDecipheriv('aes-' + key.length * 8 + '-ecb', key, null);
  d.setAutoPadding(false);
  return Buffer.concat([d.update(block), d.final()]);
}

function deriveIV(key, firstBlock, prefix16) {
  const dec = ecbDecryptBlock(key, firstBlock);
  const iv = Buffer.alloc(16);
  for (let i = 0; i < 16; i++) iv[i] = dec[i] ^ prefix16[i];
  return iv;
}

function cbcDecrypt(ct, key, iv) {
  const d = crypto.createDecipheriv(aesAlgo(key), key, iv);
  d.setAutoPadding(false);
  return Buffer.concat([d.update(ct), d.final()]);
}

function cbcEncrypt(pt, key, iv) {
  const c = crypto.createCipheriv(aesAlgo(key), key, iv);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(pt), c.final()]);
}

function stripPkcs7(buf) {
  if (!buf.length) return buf;
  const pad = buf[buf.length - 1];
  if (pad < 1 || pad > 16 || pad > buf.length) return buf;
  for (let i = buf.length - pad; i < buf.length; i++) if (buf[i] !== pad) return buf;
  return buf.subarray(0, buf.length - pad);
}

function pkcs7Pad(buf) {
  const pad = 16 - (buf.length % 16);
  return Buffer.concat([buf, Buffer.alloc(pad, pad)]);
}

// Cheap key check: decrypt C2 and XOR with C1 to test whether block 2 is printable (IV-independent)
function quickCheckForKey(key, c1, c2) {
  if (!key || ![16, 24, 32].includes(key.length)) return false;
  if (!c1 || c1.length < 16 || !c2 || c2.length < 16) return false;
  try {
    const p2 = ecbDecryptBlock(key, c2);
    let ok = 0;
    for (let i = 0; i < 16; i++) {
      const ch = p2[i] ^ c1[i];
      if (ch === 9 || ch === 10 || ch === 13 || (ch >= 32 && ch < 127)) ok++;
    }
    return ok >= 15;
  } catch (_) {
    return false;
  }
}

// Pick C1/C2 for a layout (used to pre-filter keys)
function cipherBlocks(decoded, mode) {
  if (mode === 'ivPrefix') {
    return { c1: decoded.subarray(16, 32), c2: decoded.subarray(32, 48) };
  }
  return { c1: decoded.subarray(0, 16), c2: decoded.subarray(16, 32) };
}

function modesFor(len, hint) {
  const modes = [];
  const push = (m) => { if (!modes.includes(m)) modes.push(m); };
  if (hint) push(hint);
  if (len >= 32 && len % 16 === 1) push('trailingByte');
  if (len >= 48 && len % 16 === 0) { push('derivedWhole'); push('ivPrefix'); }
  return modes;
}

// Single-prefix attempt (internal). Accepts when plaintext is >= 1000 bytes, > 0.9 printable and starts with module.exports.
function tryDecryptWith(decoded, key, mode, prefix16) {
  let ct;
  let iv;
  if (mode === 'trailingByte') {
    ct = decoded.subarray(0, decoded.length - 1);
    if (ct.length < 32 || ct.length % 16 !== 0) return null;
    iv = deriveIV(key, ct.subarray(0, 16), prefix16);
  } else if (mode === 'derivedWhole') {
    ct = decoded;
    if (ct.length < 32 || ct.length % 16 !== 0) return null;
    iv = deriveIV(key, ct.subarray(0, 16), prefix16);
  } else if (mode === 'ivPrefix') {
    iv = Buffer.from(decoded.subarray(0, 16));
    ct = decoded.subarray(16);
    if (ct.length < 32 || ct.length % 16 !== 0) return null;
  } else {
    return null;
  }

  let padded;
  try {
    padded = cbcDecrypt(ct, key, iv);
  } catch (_) {
    return null;
  }
  if (padded.length < 1000 || printableRatio(padded) <= 0.9) return null;
  if (!isPlainAtom(padded)) return null;

  return { mode, key, iv, ct, plain: stripPkcs7(padded) };
}

// Try to decrypt; on success return { mode, key, iv, ct, plain }.
//
// The first-block prefix is usually "module.exports= " (space), but some cracked builds replace byte 16
// with a Tab ("module.exports=\t"). That byte feeds the "derive IV from C1" step, so a wrong prefix
// only flips the 16th byte of block 1 while still passing the printable check.
//   - with expectedHash (asar integrity.hash = plaintext sha256), try both prefixes
//     and let the hash pick the right one, keeping decrypt and repeat crack stable;
//   - without it, keep the old behavior (only the given prefix16).
function tryDecrypt(decoded, key, mode, prefix16, expectedHash) {
  const alt = Buffer.from(prefix16);
  alt[15] = alt[15] === 0x20 ? 0x09 : 0x20; // space <-> Tab
  const tries = expectedHash ? [prefix16, alt] : [prefix16];
  let fallback = null;
  for (const p16 of tries) {
    const r = tryDecryptWith(decoded, key, mode, p16);
    if (!r) continue;
    if (expectedHash && sha256(r.plain) === expectedHash) return r;
    if (!fallback) fallback = r;
  }
  return fallback;
}

// Encrypt for a layout (plaintext is PKCS7-padded; iv must be supplied)
function encryptAtom(plain, key, mode, iv, trailer) {
  const padded = pkcs7Pad(plain);
  const ct = cbcEncrypt(padded, key, iv);
  if (mode === 'ivPrefix') return Buffer.concat([iv, ct]);
  if (mode === 'trailingByte') return Buffer.concat([ct, Buffer.from([trailer == null ? 1 : trailer])]);
  return ct;
}

// Decrypt atom.js ciphertext with a known IV (used to verify a repacked asar).
// Unlike tryDecrypt, it does not derive the IV from the plaintext prefix but uses the encryption IV directly,
// so even a first block rewritten to "module.exports=\t" round-trips byte for byte.
function decryptWithIv(blob, key, mode, iv) {
  const decoded = b64decode(blob);
  let ct;
  if (mode === 'trailingByte') ct = decoded.subarray(0, decoded.length - 1);
  else if (mode === 'ivPrefix') ct = decoded.subarray(16);
  else ct = decoded;
  if (!ct.length || ct.length % 16 !== 0) return null;
  try {
    return stripPkcs7(cbcDecrypt(ct, key, iv));
  } catch (_) {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 4. Extract keys from main.node
// ---------------------------------------------------------------------------

// Immediate-assembly detection: collect
//   mov dword ptr [rbp+disp8], imm32   (C7 45 dd ii ii ii ii)
//   mov dword ptr [rsp+disp8], imm32   (C7 44 24 dd ii ii ii ii)
// Find 8 dwords with consecutive disp (step 4) and rebuild the 32-byte key in ascending address order.
// Covers MSVC codegen such as 1.2.4 / 1.6.7.
function extractImmediateCandidates(buf) {
  const entries = [];
  for (let i = 0; i + 8 <= buf.length; i++) {
    if (buf[i] !== 0xc7) continue;
    if (buf[i + 1] === 0x45) {
      entries.push({ addr: i, group: 'rbp', disp: buf[i + 2], imm: buf.readUInt32LE(i + 3) });
    } else if (buf[i + 1] === 0x44 && buf[i + 2] === 0x24) {
      entries.push({ addr: i, group: 'rsp', disp: buf[i + 3], imm: buf.readUInt32LE(i + 4) });
    }
  }

  const out = [];
  const seen = new Set();
  for (let j = 0; j < entries.length; j++) {
    const start = entries[j];
    const map = new Map([[start.disp, start]]);
    let lastAddr = start.addr;
    for (let k = j + 1; k < entries.length && map.size < 8; k++) {
      const e = entries[k];
      if (e.addr - lastAddr > 0x80) break;
      if (e.group !== start.group) continue;
      if (!map.has(e.disp)) { map.set(e.disp, e); lastAddr = e.addr; }
    }
    if (map.size < 8) continue;

    const disps = [...map.keys()].sort((a, b) => a - b);
    let consecutive = true;
    for (let t = 1; t < 8; t++) {
      if (disps[t] !== disps[0] + 4 * t) { consecutive = false; break; }
    }
    if (!consecutive) continue;

    const key = Buffer.alloc(32);
    for (let t = 0; t < 8; t++) key.writeUInt32LE(map.get(disps[t]).imm >>> 0, t * 4);
    const hex = key.toString('hex');
    if (seen.has(hex)) continue;
    seen.add(hex);
    out.push({ key, name: 'main.node immediate @0x' + start.addr.toString(16) });
    if (out.length > 2000) break;
  }
  return out;
}

function scanContiguous(buf, check) {
  for (let i = 0; i + 32 <= buf.length; i++) {
    const key = buf.subarray(i, i + 32);
    if (check(key)) return { key, off: i };
  }
  return null;
}

// ---------------------------------------------------------------------------
// 5. Patch sets and rule execution
// ---------------------------------------------------------------------------

function loadExtraProfiles(file) {
  const json = readJsonSafe(file);
  if (!json) throw new Error('cannot read rules file: ' + file);
  const added = [];
  for (const [id, spec] of Object.entries(json)) {
    if (!spec || !spec.key) throw new Error('rule ' + id + ' is missing key');
    const key = Buffer.from(String(spec.key).replace(/[^0-9a-fA-F]/g, ''), 'hex');
    if (![16, 24, 32].includes(key.length)) throw new Error('rule ' + id + ' has an invalid key length');
    const rules = (spec.patches || []).map((r) => ({
      name: r.name || 'custom',
      re: new RegExp(r.find, r.flags || ''),
      to: r.replace == null ? '' : r.replace,
      all: !!r.all,
      optional: !!r.optional,
      done: r.done ? new Function('src', 'return (' + r.done + ');') : null,
    }));
    PROFILES.unshift({
      id,
      match: spec.match ? new RegExp(spec.match) : new RegExp('^' + id.replace(/\./g, '\\.') + '$'),
      key: key.toString('hex'),
      layout: spec.layout || null,
      patchSet: 'generic', // fall back to generic when no custom rules were given
      customRules: rules.length ? rules : null,
    });
    added.push(id);
  }
  return added;
}

function resolveProfile(version) {
  if (!version) return null;
  for (const p of PROFILES) {
    p.match.lastIndex = 0;
    if (p.match.test(version)) return p;
  }
  return null;
}

// Choose the patch set: --patch-set > --rules custom > version profile > --generic.
// Returns { name, rules }; null means no rules available (cmdPatch then infers from the code shape).
// 1.10.x+ launch versions bypass this path (diverted earlier by isLaunchPatchSet / patchMode).
function selectPatchRules(profile, opts) {
  if (opts.patchSet) {
    const rules = PATCH_SETS[opts.patchSet];
    if (!rules) throw new Error('unknown patch set: ' + opts.patchSet + ' (auto | generic; launch uses the loader hook path)');
    return { name: opts.patchSet, rules };
  }
  if (profile && profile.customRules) return { name: profile.id, rules: profile.customRules };

  const name = profile ? (profile.patchSet || 'auto') : (opts.generic ? 'generic' : null);
  const rules = name && PATCH_SETS[name];
  return rules ? { name, rules } : null;
}

// Whether a rule matches (supports both re and apply shapes)
function ruleHit(src, r) {
  if (typeof r.apply === 'function') {
    const res = r.apply(src);
    return !!(res && res.count);
  }
  r.re.lastIndex = 0;
  return r.re.test(src);
}

// Whether a rule is already in its patched form
function ruleDone(src, r) {
  return r.done ? !!r.done(src) : false;
}

function applyRules(src, rules) {
  let out = src;
  const report = [];

  for (const r of rules) {
    const already = ruleDone(out, r);
    if (already) {
      report.push({ name: r.name, status: 'skip' });
      continue;
    }

    // Custom replacement (structure-driven, length-preserving)
    if (typeof r.apply === 'function') {
      const before = Buffer.byteLength(out, 'utf8');
      const res = r.apply(out) || { out, count: 0 };
      if (!res.count) {
        report.push({ name: r.name, status: 'miss', optional: !!r.optional });
        continue;
      }
      out = res.out;
      report.push({
        name: r.name,
        status: 'ok',
        at: res.at,
        matched: res.matched,
        count: res.count,
        delta: Buffer.byteLength(out, 'utf8') - before,
      });
      continue;
    }

    const re = r.all && !r.re.flags.includes('g')
      ? new RegExp(r.re.source, r.re.flags + 'g')
      : r.re;
    re.lastIndex = 0;
    const m = out.match(re);
    if (!m) {
      report.push({ name: r.name, status: 'miss', optional: !!r.optional });
      continue;
    }
    const before = Buffer.byteLength(out, 'utf8');
    out = out.replace(re, r.to);
    report.push({
      name: r.name,
      status: 'ok',
      at: m.index,
      matched: Buffer.byteLength(m[0], 'utf8'),
      count: r.all ? m.length : 1,
      delta: Buffer.byteLength(out, 'utf8') - before,
    });
  }

  return { out, report };
}

// Print the patch report; returns whether a required rule failed
function printRuleReport(report) {
  let failed = false;
  for (const r of report) {
    if (r.status === 'ok') {
      let extra = '';
      if (r.at !== undefined) {
        extra = '  (@' + r.at + ', matched ' + r.matched + ' bytes' +
          (r.count > 1 ? ', ' + r.count + ' spots' : '') +
          ', length ' + formatDelta(r.delta) + ')';
      } else if (r.delta !== undefined) {
        extra = '  (length ' + formatDelta(r.delta) + ')';
      }
      console.log('  [ok] ' + r.name + extra);
    } else if (r.status === 'skip') {
      console.log('  [--] ' + r.name + '  (already applied)');
    } else if (r.optional) {
      console.log('  [~~] ' + r.name + '  (optional, no match)');
    } else {
      console.log('  [!!] ' + r.name + '  (no match)');
      failed = true;
    }
  }
  return failed;
}

// Length check: adaptive patches must not change byte length; warn on mismatch
function warnLengthChange(beforeBytes, afterBytes) {
  if (beforeBytes === afterBytes) {
    console.log('  [ok] length preserved: ' + beforeBytes + ' bytes');
    return true;
  }
  console.log('  [!!] length changed: ' + beforeBytes + ' -> ' + afterBytes
    + ' bytes (adaptive patches should preserve length; check the patch set)');
  return false;
}

// Byte-compare against the --ref file; returns whether they match
function compareWithRef(outBuf, refPath) {
  const refBuf = fs.readFileSync(refPath);
  const same = outBuf.equals(refBuf);
  console.log('\n=== Compare with reference ===');
  log('Reference', refPath);
  log('sha256', sha256(refBuf));
  log('Identical', same);
  if (!same) {
    const a = outBuf.toString('utf8');
    const b = refBuf.toString('utf8');
    const n = Math.min(a.length, b.length);
    let i = 0;
    while (i < n && a[i] === b[i]) i++;
    log('First diff @', i);
    console.log('    this tool: ' + JSON.stringify(a.slice(i, i + 100)));
    console.log('    reference: ' + JSON.stringify(b.slice(i, i + 100)));
  }
  return same;
}

// Without --version, infer the patch set from auto rule hits (partial hits are still tried; misses show in the report)
function inferPatchSet(src) {
  const rules = PATCH_SETS.auto;
  return rules.some((r) => ruleHit(src, r) || ruleDone(src, r)) ? 'auto' : null;
}

// ---------------------------------------------------------------------------
// 5.1 1.10.x-1.14.x: launch.dist.js loader hook
// ---------------------------------------------------------------------------

// Trailing business-entry require in launch.dist.js, e.g. require("./atom.compiled.dist.jsc");
// The leading separator (, or ;) and quote style vary across 1.10.x-1.14.x; both are handled.
const LAUNCH_REQUIRE_RE = /([,;]?)\s*(require\((["'])\.\/[^"']+\.(?:jsc|cjsc)\3\);?)\s*$/;

// 1.10.x-1.14.x launch.dist.js shape: V8 loader + trailing require("./*.jsc")
function looksLikeLaunchSource(src) {
  if (typeof src !== 'string') return false;
  const hasLoader = src.indexOf('Module._extensions[".jsc"]') >= 0
    || src.indexOf("Module._extensions['.jsc']") >= 0;
  return hasLoader && LAUNCH_REQUIRE_RE.test(src);
}

// Whether the loader hook is already injected (detected via the PRISTINE_LAUNCH marker)
function isPatchedLaunchSource(src) {
  return typeof src === 'string'
    && src.indexOf('const PRISTINE_LAUNCH = Buffer.from(') >= 0;
}

// Recover the original loader bytes from a patched launch.dist.js
function extractPristineLaunch(src) {
  const m = src.match(/const PRISTINE_LAUNCH = Buffer\.from\("([^"]+)", "base64"\);/);
  if (!m) return null;
  try { return Buffer.from(m[1], 'base64'); } catch (_) { return null; }
}

// Fill the hook template with the original loader's base64 (two placeholders: comment and code)
function buildLoaderHook(pristineBuf) {
  const b64 = Buffer.isBuffer(pristineBuf)
    ? pristineBuf.toString('base64')
    : String(pristineBuf);
  return LOADER_HOOK_TEMPLATE.split('__PRISTINE_BASE64__').join(b64);
}

// Produce the hook-injected version from an original launch.dist.js.
//
//   before: ...d)},require("./atom.compiled.dist.jsc");
//   after:  ...d)};
//         (() => { ...loader hook... })();
//         require("./atom.compiled.dist.jsc");
//
// The trailing require target may change between 1.10.x-1.14.x and is kept verbatim.
function composePatchedLaunch(originalSrc) {
  const m = originalSrc.match(LAUNCH_REQUIRE_RE);
  if (!m) return null;
  const body = originalSrc.slice(0, m.index).replace(/[\s,;]+$/, '');
  return body + ';\n' + buildLoaderHook(Buffer.from(originalSrc, 'utf8')) + '\n' + m[2] + '\n';
}

// Apply the 1.10.x-1.14.x patch to launch.dist.js.
// If the input is already patched, restore the original loader from PRISTINE_LAUNCH and regenerate,
// so repeated runs are idempotent and the hook template can be replaced later.
function patchLaunchSource(src) {
  const report = [];
  let original = src;
  let already = false;

  if (isPatchedLaunchSource(src)) {
    already = true;
    const pristine = extractPristineLaunch(src);
    if (!pristine) {
      report.push({ name: 'parse injected PRISTINE_LAUNCH', status: 'miss' });
      return { out: src, report, failed: true, already };
    }
    original = pristine.toString('utf8');
    report.push({ name: 'loader hook already injected', status: 'skip' });
  }

  const out = composePatchedLaunch(original);
  if (out === null) {
    report.push({ name: 'match the atom entry require in launch.dist.js', status: 'miss' });
    return { out: src, report, failed: true, already };
  }

  report.push({
    name: 'inject launch.dist.js loader hook',
    status: out === src ? 'skip' : 'ok',
    delta: out.length - src.length,
  });

  // Idempotency: regenerate from the PRISTINE stored in the output; it must be identical.
  const pristine2 = extractPristineLaunch(out);
  const again = pristine2 ? composePatchedLaunch(pristine2.toString('utf8')) : null;
  if (again !== out) {
    report.push({ name: 'loader hook idempotency check', status: 'miss' });
    return { out, report, failed: true, already };
  }

  return { out, report, failed: false, already };
}

// Whether the patch command should use the 1.10.x-1.14.x launch.dist.js flow
function isLaunchPatchRequest(opts, profile, input, src) {
  if (isLaunchPatchSet(opts.patchSet)) return true;
  if (profile && profile.patchMode === 'launch') return true;
  if (/launch\.dist\.js$/i.test(String(input))) return true;
  return looksLikeLaunchSource(src);
}

// Whether repack / crack should treat this as launch.dist.js (versions without atom.js)
function wantsLaunch(asar, profile, opts) {
  if (isLaunchPatchSet(opts.patchSet)) return true;
  if (profile && profile.patchMode === 'launch') return true;
  return !findEntry(asar, 'atom.js') && !!findEntry(asar, 'launch.dist.js');
}

// Patch launch.dist.js, print the report and return { res, failed }
function applyLaunchPatch(src) {
  console.log('\n=== Patch ===');
  log('Rule set', LAUNCH_PATCH_SET + ' (launch.dist.js loader hook)');
  const res = patchLaunchSource(src);
  const failed = printRuleReport(res.report) || res.failed;
  return { res, failed };
}

// ---------------------------------------------------------------------------
// 6. Path and version detection
// ---------------------------------------------------------------------------

function resolveAsarArg(p) {
  if (!p) return null;
  let st = null;
  try { st = fs.statSync(p); } catch (_) { }
  if (st && st.isDirectory()) {
    for (const c of [path.join(p, 'resources', 'app.asar'), path.join(p, 'app.asar')]) {
      if (fs.existsSync(c)) return c;
    }
    throw new Error('app.asar not found under directory: ' + p);
  }
  return p;
}

function defaultMainNode(asarPath) {
  const dir = path.dirname(asarPath);
  const cands = [
    path.join(dir, 'app.asar.unpacked', 'main.node'),
    path.join(dir, '..', 'app.asar.unpacked', 'main.node'),
  ];
  for (const c of cands) if (fs.existsSync(c)) return c;
  return cands[0];
}

// atom.js ciphertext, candidate layouts and main.node (shared by crack / repack)
function atomLayout(asar, opts, profile) {
  const entry = findEntry(asar, 'atom.js');
  if (!entry) throw new Error('atom.js not found in asar');
  if (entry.node.unpacked) throw new Error('atom.js is unpacked; not supported');
  const decoded = b64decode(readEntry(asar, entry.node));
  const modes = modesFor(decoded.length, opts.layout || (profile && profile.layout));
  if (!modes.length) throw new Error('cannot determine the atom.js layout');
  const mainNodePath = opts.mainNode || (asar.path ? defaultMainNode(asar.path) : null);
  return {
    entry,
    decoded,
    modes,
    mainNodePath,
    mainNode: mainNodePath ? readMaybe(mainNodePath) : null,
    integrity: entry.node.integrity ? entry.node.integrity.hash : null,
  };
}

function detectVersion(asar, opts) {
  if (opts.version) return { version: opts.version, source: '--version' };
  // 1) package.json inside the asar
  try {
    const pkg = JSON.parse(entryBuffer(asar, 'package.json').toString('utf8'));
    if (pkg && pkg.version) return { version: pkg.version, source: 'asar:package.json' };
  } catch (_) { }
  // 2) package.json next to the asar (resources/package.json)
  const pkgPath = path.join(path.dirname(asar.buf.__path || ''), 'package.json');
  if (asar.buf.__path) {
    const pkg = readJsonSafe(pkgPath);
    if (pkg && pkg.version) return { version: pkg.version, source: pkgPath };
  }
  return { version: null, source: null };
}

// ---------------------------------------------------------------------------
// 7. Key candidates
// ---------------------------------------------------------------------------

function candidateKeys(ctx) {
  const { opts, decoded, modes, prefix16, mainNode, profile } = ctx;
  const out = [];
  const seen = new Set();

  const add = (buf, name) => {
    if (!buf || ![16, 24, 32].includes(buf.length)) return false;
    const hex = buf.toString('hex');
    if (seen.has(hex)) return false;
    seen.add(hex);
    out.push({ key: buf, name });
    return true;
  };

  if (opts.key) {
    const k = Buffer.from(opts.key.replace(/[^0-9a-fA-F]/g, ''), 'hex');
    if (![16, 24, 32].includes(k.length)) throw new Error('--key needs 16/24/32 bytes (32/48/64 hex chars)');
    add(k, '--key');
  }

  // Prefer the key of the matched version
  if (profile && profile.key) add(Buffer.from(profile.key, 'hex'), 'profile: ' + profile.id);

  // Remaining built-in keys (fallback when the version guess is wrong)
  for (const p of PROFILES) {
    if (p.key) add(Buffer.from(p.key, 'hex'), 'built-in: ' + p.id);
  }

  // main.node immediates
  if (opts.extract && mainNode) {
    const all = extractImmediateCandidates(mainNode);
    for (const c of all) {
      let ok = false;
      for (const mode of modes) {
        const { c1, c2 } = cipherBlocks(decoded, mode);
        if (quickCheckForKey(c.key, c1, c2)) { ok = true; break; }
      }
      if (ok) add(c.key, c.name);
    }
  }

  return out;
}

// Try each candidate key x layout, returning { keys, result }.
// result is null when all fail; with allowScan, linearly scan main.node last.
function solveDecrypt({ decoded, modes, prefix16, opts, profile, mainNode, integrity, allowScan }) {
  const keys = candidateKeys({ opts, decoded, modes, prefix16, mainNode, profile });

  const tryKey = (key, name) => {
    for (const mode of modes) {
      const r = tryDecrypt(decoded, key, mode, prefix16, integrity);
      if (r) { r.keyName = name; return r; }
    }
    return null;
  };

  let result = null;
  for (const c of keys) {
    result = tryKey(c.key, c.name);
    if (result) break;
  }

  if (!result && allowScan && opts.scan && mainNode) {
    console.log('  --scan: sliding 32-byte scan...');
    scanContiguous(mainNode, (key) => {
      result = tryKey(key, 'linear scan');
      return !!result;
    });
  }

  return { keys, result };
}

// ---------------------------------------------------------------------------
// 8. Commands
// ---------------------------------------------------------------------------

function loadAsar(p) {
  const file = resolveAsarArg(p);
  const buf = fs.readFileSync(file);
  buf.__path = file; // lets detectVersion find package.json next to the asar
  const asar = parseAsar(buf);
  asar.path = file;
  return { file, buf, asar };
}

// Whether to treat the target as an asar: directory, ".asar" suffix, or asar header content.
// The content check supports backup names like app.asar.1.9.5.original.
function isAsarInput(target) {
  if (/\.asar$/i.test(target)) return true;
  let st;
  try { st = fs.statSync(target); } catch (_) { return false; }
  if (st.isDirectory()) return true;
  try {
    const fd = fs.openSync(target, 'r');
    const head = Buffer.alloc(16);
    try { fs.readSync(fd, head, 0, 16, 0); } finally { fs.closeSync(fd); }
    return head.readUInt32LE(0) === 4 && head.readUInt32LE(12) > 0;
  } catch (_) {
    return false;
  }
}

function cmdInfo(args, opts) {
  const { file, buf, asar } = loadAsar(args[0]);
  const { version, source } = detectVersion(asar, opts);
  const profile = resolveProfile(version);

  console.log('=== app.asar ===');
  log('File', file);
  log('Size', buf.length);
  log('sha256', sha256(buf));
  log('dataStart', asar.dataStart);

  console.log('\n=== Version ===');
  log('version', version || '(unknown)');
  log('source', source || '-');
  if (profile) {
    log('profile', profile.id);
    if (profile.patchMode === 'launch') {
      log('patch mode', 'launch.dist.js loader hook');
      log('AES key', '(n/a: business code is V8 bytecode)');
      log('expected layout', '(n/a)');
      log('patch set', LAUNCH_PATCH_SET);
    } else {
      log('AES key', profile.key || '(from main.node / --key)');
      log('expected layout', profile.layout || '(auto)');
      log('patch set', profile.customRules ? 'custom' : (profile.patchSet || 'auto'));
    }
  } else if (version) {
    console.log('  [!] no matching version profile; decryption falls back to the built-in key table + main.node extraction');
  }

  console.log('\n=== Entries ===');
  for (const e of collectEntries(asar.header)) {
    const bits = [
      'size=' + e.node.size,
      e.node.unpacked ? 'unpacked' : 'offset=' + e.node.offset,
    ];
    if (e.node.integrity && e.node.integrity.hash) bits.push('sha256=' + e.node.integrity.hash.slice(0, 12) + '...');
    log('  ' + e.path, bits.join('  '));
  }

  // atom.js shape
  const atom = findEntry(asar, 'atom.js');
  if (atom && !atom.node.unpacked) {
    const blob = readEntry(asar, atom.node);
    const plain = isPlainAtom(blob);
    log('\natom.js shape', plain ? 'plaintext (not encrypted)' : 'Base64 ciphertext');
    if (!plain) log('  decoded length', b64decode(blob).length);
  }

  // 1.10.x-1.14.x: launch.dist.js + V8 bytecode
  const launch = findEntry(asar, 'launch.dist.js');
  if (launch && !launch.node.unpacked) {
    const src = readEntry(asar, launch.node).toString('utf8');
    const patched = isPatchedLaunchSource(src);
    log('\nlaunch.dist.js shape', patched ? 'loader hook injected' : 'original (unpatched)');
    if (patched) {
      const pristine = extractPristineLaunch(src);
      if (pristine) log('  PRISTINE_LAUNCH', pristine.length + ' bytes');
    }
    const jsc = findJscEntry(asar);
    if (jsc) {
      log('business bytecode', jsc.path + ' (' + jsc.node.size + ' bytes, V8 bytecode)');
    }
  }
}

function cmdDecrypt(args, opts) {
  const target = args[0];
  if (!target) throw new Error('missing input: asar / install directory / atom.js');

  const outPath = args[1] || opts.out || path.join(process.cwd(), 'atom_decrypted.js');
  let version = opts.version || null;
  let versionSource = opts.version ? '--version' : null;
  let mainNodePath = opts.mainNode || null;
  let atomBlob;
  let atomIntegrity = null;
  let launchBlob = null;
  let launchPath = null;
  let asar = null;
  let file = null;

  if (isAsarInput(target)) {
    const loaded = loadAsar(target);
    file = loaded.file;
    asar = loaded.asar;
    const v = detectVersion(asar, opts);
    version = v.version || version;
    versionSource = v.source || versionSource;
    const ae = findEntry(asar, 'atom.js');
    const le = findEntry(asar, 'launch.dist.js');
    if (!ae && le) {
      // 1.10.x-1.14.x has no atom.js to decrypt; export the main entry instead.
      if (le.node.unpacked) throw new Error('launch.dist.js is unpacked; read it from disk instead: ' + le.path);
      launchBlob = readEntry(asar, le.node);
      launchPath = le.path;
    } else {
      mainNodePath = mainNodePath || defaultMainNode(file);
      atomIntegrity = ae && ae.node.integrity ? ae.node.integrity.hash : null;
      atomBlob = entryBuffer(asar, 'atom.js');
    }
  } else {
    const buf = readMaybe(target);
    if (!buf) throw new Error('cannot read file: ' + target);
    atomBlob = buf;
  }

  const profile = resolveProfile(version);
  const prefix16 = makePrefix16(opts);

  console.log('=== Input ===');
  if (file) log('asar', file);
  log('version', version || '(unknown)');
  if (versionSource) log('version source', versionSource);
  if (profile) log('profile', profile.id);
  if (mainNodePath) log('main.node', mainNodePath);

  // 1.10.x-1.14.x: no atom.js; export launch.dist.js (business code lives in V8 bytecode).
  if (launchBlob) {
    const dest = args[1] || opts.out || path.join(process.cwd(), path.basename(launchPath));
    const jsc = asar && findJscEntry(asar);
    console.log('\n=== 1.10.x-1.14.x layout ===');
    log('main entry', launchPath + ' (' + launchBlob.length + ' bytes)');
    log('business code', (jsc ? jsc.path : 'atom.compiled.dist.jsc') + ' (V8 bytecode, no decryption needed)');
    log('patch mode', 'inject a loader hook into launch.dist.js (use patch/crack)');
    ensureDir(dest);
    fs.writeFileSync(dest, launchBlob);
    log('[✓] written', dest);
    return;
  }

  // Already plaintext?
  if (isPlainAtom(atomBlob)) {
    log('\natom.js is already plaintext', atomBlob.length + ' bytes');
    ensureDir(outPath);
    fs.writeFileSync(outPath, atomBlob);
    log('[✓] written', outPath);
    return;
  }

  const decoded = b64decode(atomBlob);
  const modes = modesFor(decoded.length, profile && profile.layout);
  if (!modes.length) {
    throw new Error('decoded length ' + decoded.length + ' matches no known layout (len%16 should be 0 or 1)');
  }

  console.log('\n=== atom.js ===');
  log('base64 length', atomBlob.toString('latin1').replace(/\s+/g, '').length);
  log('decoded length', decoded.length);
  log('layouts tried', modes.join(' / '));
  if (modes.includes('trailingByte')) {
    log('trailer byte', '0x' + decoded[decoded.length - 1].toString(16).padStart(2, '0'));
  }

  const mainNode = mainNodePath ? readMaybe(mainNodePath) : null;
  if (mainNodePath && !mainNode) console.log('  [i] cannot read main.node; skipping extraction');

  console.log('\n=== Key candidates ===');
  const { keys, result } = solveDecrypt({
    decoded, modes, prefix16, opts, profile, mainNode,
    integrity: atomIntegrity, allowScan: true,
  });
  log('candidates', keys.length);
  if (keys.length === 0) throw new Error('no key candidates; specify one with --key');

  console.log('\n=== Decrypt attempts ===');
  if (!result) {
    throw new Error([
      'All candidate keys failed. Possible causes:',
      '  1) the key for this version is not in the table and could not be extracted from main.node;',
      '  2) the layout/padding differs for this version;',
      'Fix: pass --key <hex>, add a profile with --rules, or dump the plaintext with the frida command.',
    ].join('\n'));
  }

  log('matched key', result.keyName);
  log('AES key', result.key.toString('hex'));
  log('layout', result.mode);
  log('IV', result.iv.toString('hex'));
  log('ciphertext length', result.ct.length);
  log('plaintext length', result.plain.length);
  log('plaintext sha256', sha256(result.plain));

  ensureDir(outPath);
  fs.writeFileSync(outPath, result.plain);
  console.log('\n[✓] written: ' + outPath);
}

function cmdPatch(args, opts) {
  const input = args[0];
  if (!input) throw new Error('missing input: plaintext atom.js / launch.dist.js');
  const srcBuf = fs.readFileSync(input);
  const src = srcBuf.toString('utf8');

  console.log('=== Input ===');
  log('file', input);
  log('bytes', srcBuf.length);
  log('sha256', sha256(srcBuf));

  const profile = resolveProfile(opts.version);

  // 1.10.x-1.14.x: launch.dist.js + V8 bytecode; use the loader hook injection flow.
  if (isLaunchPatchRequest(opts, profile, input, src)) {
    return cmdPatchLaunch(input, src, args, opts);
  }

  let sel = selectPatchRules(profile, opts);
  if (!sel) {
    const inferred = inferPatchSet(src);
    if (inferred) {
      sel = { name: inferred, rules: PATCH_SETS[inferred] };
      console.log('\n[i] no --version given; inferred patch set from the code shape: ' + inferred);
    }
  }
  if (!sel) {
    throw new Error(profile
      ? 'no patch rules available for version ' + profile.id
      : 'cannot determine version/patch set. Use --version <ver> or --patch-set <auto|generic>');
  }
  const { name: setName, rules } = sel;

  console.log('\n=== Patch ===');
  log('rule set', setName);
  const { out, report } = applyRules(src, rules);
  let failed = printRuleReport(report);

  const outBuf = Buffer.from(out, 'utf8');
  printBytes('\n=== Result ===', outBuf);
  warnLengthChange(srcBuf.length, outBuf.length);

  // Idempotency self-check
  const again = applyRules(out, rules);
  if (again.out !== out) {
    console.log('  [!!] idempotency check failed');
    failed = true;
  }

  finishPatchFile(input, outBuf, failed, args, opts, 'a required patch did not match; nothing written (use --force to write anyway)');
}

// 1.10.x-1.14.x: only inject the loader hook into launch.dist.js
function cmdPatchLaunch(input, src, args, opts) {
  const { res, failed } = applyLaunchPatch(src);
  const outBuf = Buffer.from(res.out, 'utf8');
  printBytes('\n=== Result ===', outBuf);
  finishPatchFile(input, outBuf, failed, args, opts, 'launch.dist.js patch failed; nothing written (use --force to write anyway)');
}

// patch output tail: --ref comparison, --check, --force gate, file write
function finishPatchFile(input, outBuf, failed, args, opts, missMessage) {
  if (opts.ref && !compareWithRef(outBuf, opts.ref)) failed = true;

  if (opts.check) {
    console.log('\n[check] no file written');
    process.exit(failed ? 1 : 0);
  }
  if (failed && !opts.force) {
    console.error('\n[!] ' + missMessage);
    process.exit(1);
  }

  const dest = args[1] || opts.out || defaultPatchOut(input);
  ensureDir(dest);
  fs.writeFileSync(dest, outBuf);
  console.log('\n[✓] written: ' + dest);
}

function defaultPatchOut(input) {
  const dir = path.dirname(input);
  const base = path.basename(input);
  if (/origin/i.test(base)) {
    return path.join(dir, base.replace(/origin/ig, '_crack').replace(/-_crack/, '_crack'));
  }
  return path.join(dir, base.replace(/\.js$/i, '') + '.patched.js');
}

function cmdSelftest(args, opts) {
  const { file, buf, asar } = loadAsar(args[0]);
  console.log('=== self-test: rebuild original content ===');
  log('File', file);
  log('Size', buf.length);
  log('sha256', sha256(buf));

  const rebuilt = rebuildAsar(asar, {
    storedOf: (p, orig) => orig,
    logicalOf: () => null,
    updateIntegrity: false,
  });

  const same = rebuilt.equals(buf);
  log('rebuilt size', rebuilt.length);
  log('rebuilt sha256', sha256(rebuilt));
  log('byte-identical', same);
  if (!same) {
    const n = Math.min(rebuilt.length, buf.length);
    let i = 0;
    while (i < n && rebuilt[i] === buf[i]) i++;
    log('First diff @', i);
    throw new Error('rebuilt container differs from the original asar');
  }
  console.log('[✓] container rebuilt byte-identically');
}

// Shared by repack / crack: parse the asar, identify key + layout, encrypt and rebuild
function repackWith(asar, atomPath, opts, patchedPlain) {
  const prefix16 = makePrefix16(opts);

  const { version } = detectVersion(asar, opts);
  const profile = resolveProfile(version);
  const { entry: atomEntry, decoded, modes, mainNode, integrity } = atomLayout(asar, opts, profile);
  const atomPathInAsar = atomEntry.path;

  console.log('=== Original asar ===');
  log('file', asar.path || '(buffer)');
  log('version', version || '(unknown)');
  log('atom entry', atomPathInAsar + ', size=' + atomEntry.node.size);
  log('ciphertext length', decoded.length);

  console.log('\n=== Identify key / layout ===');
  const { result: orig } = solveDecrypt({
    decoded, modes, prefix16, opts, profile, mainNode, integrity,
    allowScan: false,
  });
  if (!orig) throw new Error('cannot decrypt the original atom.js, so key/layout is unknown (try --key/--layout)');

  log('matched key', orig.keyName);
  log('AES key', orig.key.toString('hex'));
  log('layout', orig.mode);
  log('original sha256', sha256(orig.plain));

  const plain = patchedPlain || fs.readFileSync(atomPath);
  if (!isPlainAtom(plain)) {
    throw new Error('input is not a plaintext atom.js (does not start with module.exports)');
  }

  console.log('\n=== Encrypt new atom.js ===');
  log('plaintext', atomPath);
  log('plaintext size', plain.length);
  log('plaintext sha256', sha256(plain));

  // IV: Typora uses a fixed IV, which must be carried over from the original asar; ivPrefix carries it in the ciphertext
  let iv = null;
  if (opts.iv) {
    iv = /^zero$/i.test(opts.iv) ? Buffer.alloc(16) : Buffer.from(opts.iv.replace(/[^0-9a-fA-F]/g, ''), 'hex');
    if (iv.length !== 16) throw new Error('--iv needs 16-byte hex or "zero"');
  } else if (orig.mode === 'ivPrefix') {
    iv = crypto.randomBytes(16);
  } else {
    iv = orig.iv;
  }
  log('IV', iv.toString('hex') + (opts.iv ? '  [--iv]' : '  [from original asar]'));

  const trailer = orig.mode === 'trailingByte' ? decoded[decoded.length - 1] : null;
  const newCt = encryptAtom(plain, orig.key, orig.mode, iv, trailer);
  const newBlob = Buffer.from(newCt.toString('base64'), 'latin1');
  log('new ciphertext size', newCt.length);
  log('new base64 length', newBlob.length);

  // Snapshot untouched entries for the read-back comparison
  const origPkg = (() => {
    const e = findEntry(asar, 'package.json');
    return e && !e.node.unpacked ? Buffer.from(readEntry(asar, e.node)) : null;
  })();

  const outBuf = rebuildAsar(asar, {
    storedOf: (p, o) => (p === atomPathInAsar ? newBlob : o),
    logicalOf: (p, o) => (p === atomPathInAsar ? plain : o),
    updateIntegrity: opts.integrity,
  });

  // Read-back verification
  const check = parseAsar(outBuf);
  const node2 = findEntry(check, 'atom.js').node;
  const blob2 = readEntry(check, node2);
  const back = decryptWithIv(blob2, orig.key, orig.mode, iv);
  const atomOk = !!back && back.equals(plain);
  const pkgOk = !origPkg || (() => {
    const e = findEntry(check, 'package.json');
    return !!e && !e.node.unpacked && readEntry(check, e.node).equals(origPkg);
  })();

  console.log('\n=== Read-back verification ===');
  log('atom.js round-trip ok', atomOk);
  log('package.json unchanged', pkgOk);
  if (node2.integrity) log('integrity.hash', node2.integrity.hash);
  if (!atomOk || !pkgOk) throw new Error('read-back verification failed; output is unusable');

  return { outBuf, key: orig.key, mode: orig.mode, iv, plain };
}

// Replace one asar entry with the given content and verify it (used for launch.dist.js on 1.10.x+)
function rebuildWithEntry(asar, entryPath, contentBuf, opts) {
  const entry = findEntry(asar, entryPath);
  if (!entry) throw new Error('entry not found in asar: ' + entryPath);
  if (entry.node.unpacked) throw new Error(entryPath + ' is unpacked; not supported');

  const outBuf = rebuildAsar(asar, {
    storedOf: (p, orig) => (p === entry.path ? contentBuf : orig),
    logicalOf: (p, orig) => (p === entry.path ? contentBuf : orig),
    updateIntegrity: opts.integrity,
  });

  const check = parseAsar(outBuf);
  const e2 = findEntry(check, entryPath);
  const ok = !!e2 && !e2.node.unpacked && readEntry(check, e2.node).equals(contentBuf);
  if (!ok) throw new Error('read-back failed: content of ' + entryPath + ' differs');
  return { outBuf, entry };
}

// 1.10.x-1.14.x crack: inject the loader hook into launch.dist.js, then repack
function crackLaunchAsar(asar, opts) {
  const entry = findEntry(asar, 'launch.dist.js');
  if (!entry) throw new Error('launch.dist.js not found in asar');
  if (entry.node.unpacked) throw new Error('launch.dist.js is unpacked; not supported');

  const src = readEntry(asar, entry.node).toString('utf8');
  const { res, failed } = applyLaunchPatch(src);
  if (failed && !opts.force) {
    throw new Error('launch.dist.js patch failed; no asar produced (use --force to override)');
  }

  const patched = Buffer.from(res.out, 'utf8');
  console.log('\n=== Repack ===');
  log('launch.dist.js', Buffer.byteLength(src, 'utf8') + ' -> ' + patched.length + ' bytes');
  log('patched sha256', sha256(patched));
  const { outBuf } = rebuildWithEntry(asar, entry.path, patched, opts);

  if (res.already && res.out === src) {
    console.log('  [i] input already contains the loader hook; output matches input (idempotent)');
  }

  finishAsar(opts.out || path.join(process.cwd(), 'app.cracked.asar'), outBuf,
    '[✓] cracked asar written (back up the original app.asar before installing)');
}

function cmdRepack(args, opts) {
  const asarArg = args[0];
  if (!asarArg) throw new Error('missing input: app.asar');

  if (opts.selfTest) return cmdSelftest(args, opts);

  const atomPath = args[1];
  if (!atomPath) throw new Error('missing input: plaintext atom.js (use selftest/--self-test to only verify)');

  const { file, asar } = loadAsar(asarArg);
  asar.path = file;

  const { version } = detectVersion(asar, opts);
  const profile = resolveProfile(version);
  const dest = opts.out || path.join(process.cwd(), 'app.repacked.asar');

  // 1.10.x-1.14.x: the second argument is a (patched) launch.dist.js; just replace the entry.
  if (wantsLaunch(asar, profile, opts)) {
    const launchEntry = findEntry(asar, 'launch.dist.js');
    if (!launchEntry) throw new Error('launch.dist.js not found in asar');
    const launchBuf = fs.readFileSync(atomPath);
    console.log('=== 1.10.x-1.14.x repack ===');
    log('File', file);
    log('replaced entry', launchEntry.path);
    log('new content', atomPath + ' (' + launchBuf.length + ' bytes)');
    const { outBuf } = rebuildWithEntry(asar, launchEntry.path, launchBuf, opts);
    finishAsar(dest, outBuf, '[✓] repack complete');
    return;
  }

  const { outBuf } = repackWith(asar, atomPath, opts, null);
  finishAsar(dest, outBuf, '[✓] repack complete');
}

function cmdCrack(args, opts) {
  const asarArg = args[0];
  if (!asarArg) throw new Error('missing input: app.asar / install directory');
  const { file, buf, asar } = loadAsar(asarArg);
  asar.path = file;

  const { version, source } = detectVersion(asar, opts);
  const profile = resolveProfile(version);

  console.log('=== Target ===');
  log('asar', file);
  log('Size', buf.length);
  log('sha256', sha256(buf));
  log('version', version || '(unknown)');
  if (source) log('version source', source);

  const useLaunchHook = wantsLaunch(asar, profile, opts);

  if (profile) {
    log('profile', profile.id);
    log('patch mode', profile.patchMode === 'launch' ? 'launch.dist.js loader hook' : 'atom.js text patch');
  } else if (useLaunchHook) {
    console.log('\n[i] no matching profile, but launch.dist.js + V8 bytecode layout detected:');
    console.log('    using the 1.10.x-1.14.x loader hook patch mode.');
  } else {
    console.log('\n[!] no matching version profile:');
    console.log('    decryption falls back to the built-in key table + main.node extraction; patch rules need --patch-set or --rules.');
    if (!opts.force && !opts.patchSet && !opts.generic) {
      console.log('    add --force to continue, or provide --version/--patch-set/--rules.');
      process.exit(2);
    }
  }

  // 1.10.x-1.14.x: no atom.js; inject the loader hook into launch.dist.js directly.
  if (useLaunchHook) {
    return crackLaunchAsar(asar, opts);
  }

  // 1) Decrypt
  const prefix16 = makePrefix16(opts);
  const { decoded, modes, mainNode, integrity } = atomLayout(asar, opts, profile);

  console.log('\n=== Decrypt ===');
  const { result: orig } = solveDecrypt({
    decoded, modes, prefix16, opts, profile, mainNode, integrity,
    allowScan: false,
  });
  if (!orig) throw new Error('cannot decrypt atom.js (try --key / frida)');
  log('matched key', orig.keyName);
  log('layout', orig.mode);
  log('original sha256', sha256(orig.plain));

  // 2) Patch
  console.log('\n=== Patch ===');
  const sel = selectPatchRules(profile, opts);
  if (!sel) {
    throw new Error(profile
      ? 'this version has no patch rules'
      : 'no patch set available (use --patch-set or --rules)');
  }
  log('rule set', sel.name);

  const patchedSrc = orig.plain.toString('utf8');
  const { out: patchedStr, report } = applyRules(patchedSrc, sel.rules);
  const failed = printRuleReport(report);
  if (failed && !opts.force) {
    throw new Error('a required patch did not match; no asar produced (use --force to override)');
  }

  const patched = Buffer.from(patchedStr, 'utf8');
  log('patched size', patched.length);
  log('patched sha256', sha256(patched));
  warnLengthChange(Buffer.byteLength(patchedSrc, 'utf8'), patched.length);

  // 3) Repack (reuse the same key/layout/IV logic)
  console.log('\n=== Repack ===');
  const { outBuf, key, mode, iv } = repackWith(
    asar,
    '<memory>',
    { ...opts, key: orig.key.toString('hex'), layout: orig.mode },
    patched
  );
  log('key', key.toString('hex'));
  log('layout', mode);
  log('IV', iv.toString('hex'));

  finishAsar(opts.out || path.join(process.cwd(), 'app.cracked.asar'), outBuf,
    '[✓] cracked asar written (back up the original app.asar before installing)');
}

// ---------------------------------------------------------------------------
// 9. Frida template
// ---------------------------------------------------------------------------

function buildFridaScript(outPath) {
  const outJson = JSON.stringify(outPath);
  return `// Frida script to capture the atom.js Typora decrypts at runtime (Frida 16.x / 17.x)
// generated by: typora_cracker.js frida
//
// Usage (spawn, recommended):
//   frida -f "D:\\Program Files\\Typora\\Typora.exe" -l <this script>
// Usage (attach; attach before decryption or nothing is captured):
//   frida -p <PID> -l <this script>
//
// How it works: after main.node decrypts atom.js, the plaintext crosses N-API into the JS engine;
//       this script intercepts strings >= 1000 chars starting with "module.exports" and dumps them.
// Note: Frida 17 removed Module.findExportByName / Module.getExportByName,
//       so this script uses Module.findGlobalExportByName and works on both 16 and 17.

const OUT = ${outJson};

let savedLen = 0;
const hooked = {};

function save(s) {
  try {
    const f = new File(OUT, 'wb');
    f.write(s); f.flush(); f.close();
    console.log('[+] dumped ' + s.length + ' chars -> ' + OUT);
  } catch (e) {
    console.log('[-] write failed: ' + e);
  }
}

function dump(s, ctx) {
  if (typeof s !== 'string' || s.length < 1000) return;
  if (s.indexOf('module.exports') !== 0) return;
  if (s.length <= savedLen) return;
  savedLen = s.length;
  save(s);
  try {
    console.log('[bt] ' + Thread.backtrace(ctx, Backtracer.ACCURATE)
      .slice(0, 6).map(DebugSymbol.fromAddress).join('\\n     '));
  } catch (e) {}
}

// Frida 17: global export lookup; Frida 16: legacy API fallback
function findExport(name) {
  try {
    if (typeof Module.findGlobalExportByName === 'function') {
      const a = Module.findGlobalExportByName(name);
      if (a !== null) return a;
    }
  } catch (e) {}
  try {
    if (typeof Module.findExportByName === 'function') {
      return Module.findExportByName(null, name);
    }
  } catch (e) {}
  return null;
}

function hookByName(name, handler) {
  if (hooked[name]) return true;
  const addr = findExport(name);
  if (addr === null) return false;
  hooked[name] = true;
  Interceptor.attach(addr, { onEnter: handler });
  console.log('[+] hooked ' + name + ' @ ' + addr);
  return true;
}

function install() {
  // UTF-8 main path
  const a = hookByName('napi_create_string_utf8', function (args) {
    try {
      const len = args[2].toInt32();
      if (len < 1000 || args[1].isNull()) return;
      dump(args[1].readUtf8String(len), this.context);
    } catch (e) {}
  });

  // UTF-16 fallback
  const b = hookByName('napi_create_string_utf16', function (args) {
    try {
      const len = args[2].toInt32();
      if (len < 1000 || args[1].isNull()) return;
      dump(Memory.readUtf16String(args[1], len), this.context);
    } catch (e) {}
  });

  // Latin1 fallback
  const c = hookByName('napi_create_string_latin1', function (args) {
    try {
      const len = args[2].toInt32();
      if (len < 1000 || args[1].isNull()) return;
      dump(args[1].readCString(len), this.context);
    } catch (e) {}
  });

  return a || b || c;
}

// Symbols in the main binary or lazily loaded modules may appear after the script starts; retry with polling
let tries = 0;
if (!install()) {
  console.log('[*] napi symbol not ready yet; polling...');
  const timer = setInterval(function () {
    if (install() || ++tries > 240) clearInterval(timer);
  }, 500);
}
`;
}

function cmdFrida(args, opts) {
  const outPath = args[0] || opts.out || path.join(os.tmpdir(), 'atom_plain.js');
  process.stdout.write(buildFridaScript(outPath));
}

// ---------------------------------------------------------------------------
// 10. Argument parsing / help
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const opts = {
    out: null,
    key: null,
    layout: null,
    version: null,
    prefix: null,
    mainNode: null,
    iv: null,
    ref: null,
    rules: null,
    patchSet: null,
    extract: true,
    scan: false,
    integrity: true,
    generic: false,
    force: false,
    check: false,
    selfTest: false,
    help: false,
  };
  const pos = [];

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const need = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error('missing value for ' + a);
      return v;
    };
    if (a === '--out') opts.out = need();
    else if (a === '--key') opts.key = need();
    else if (a === '--layout') opts.layout = need();
    else if (a === '--version') opts.version = need();
    else if (a === '--prefix') opts.prefix = need();
    else if (a === '--main-node') opts.mainNode = need();
    else if (a === '--iv') opts.iv = need();
    else if (a === '--ref') opts.ref = need();
    else if (a === '--rules') opts.rules = need();
    else if (a === '--patch-set') opts.patchSet = need();
    else if (a === '--scan') opts.scan = true;
    else if (a === '--no-extract') opts.extract = false;
    else if (a === '--no-integrity') opts.integrity = false;
    else if (a === '--generic') opts.generic = true;
    else if (a === '--force') opts.force = true;
    else if (a === '--check') opts.check = true;
    else if (a === '--self-test') opts.selfTest = true;
    else if (a === '-h' || a === '--help') opts.help = true;
    else if (a.startsWith('--')) throw new Error('unknown option: ' + a);
    else pos.push(a);
  }
  return { opts, pos };
}

function help() {
  console.log(`typora_cracker.js — all-in-one Typora app.asar tool

Usage:
  node typora_cracker.js <command> [args] [options]

Commands:
  info     <asar|install dir>                 show version / matched profile / entries
  decrypt  <asar|dir|atom.js> [out.js]        extract plaintext atom.js (1.10.x+ exports launch.dist.js)
  patch    <origin.js> [out.js]               patch the plaintext (1.10.x+ injects the launch loader hook)
  repack   <asar> <atom.js|launch.dist.js>    re-encrypt and repack / replace an entry
  crack    <asar|install dir> [--out f]       one-shot: decrypt/inject hook -> patch by version -> repack
  selftest <asar>                             container rebuild self-test (must be byte-identical)
  frida    [out.js]                           print a Frida script that dumps the plaintext

Version matching:
  version comes from the asar's package.json and can be overridden with --version;
  built-in: 0.9.x-1.0.x / 1.2.x / 1.3.x / 1.4.x-1.6.x / 1.7.x-1.9.x / 1.10.x-1.14.x;
  1.10.x through 1.14.x all use launch.dist.js + atom.compiled.dist.jsc (V8 bytecode),
  patched by injecting a loader hook into launch.dist.js; the bytecode is never modified.

Patch rules (atom.js in 1.2.x - 1.9.x):
  Only two edits, located structurally so they work across versions:
    1) blank the whole UNREGISTERED watermark block if(!document.querySelector(".\${className}")){...};
    2) force the hasL flag to true before console.log("[watch L]"),f(e),await g() in startL.
  Both keep byte length exact (watermark block becomes equal-length spaces; startL shortens the log text and pads),
  so no per-version padding is needed; everything uses the auto patch set;
  0.9.x-1.0.x and unknown versions use generic; 1.10.x+ uses launch (loader hook).
  Add a new version with --rules:
  {
    "1.2.99": {
      "match": "^1\\\\.2\\\\.99$",
      "key": "<hex>",
      "layout": "derivedWhole",
      "patches": [
        { "name": "example", "find": "getHasLicense:\\\\(\\\\)=>[A-Za-z_$][\\\\w$]*",
          "replace": "getHasLicense:()=>!0", "flags": "g", "all": true }
      ]
    }
  }

Options:
  --version <v>      set the version (skip auto-detection)
  --key <hex>        set the AES key (16/24/32 bytes)
  --layout <name>    derivedWhole | ivPrefix | trailingByte
  --iv <hex|zero>    set the IV when repacking (default: reuse the original asar IV)
  --prefix <str>     known first-block plaintext, default "module.exports= "
  --main-node <f>    point at main.node
  --scan             sliding 32-byte scan for the key (slow)
  --no-extract       do not extract keys from main.node
  --patch-set <n>    force a patch set (auto | generic | launch)
  --generic          apply heuristic patches when the version is unknown
  --rules <file>     add version profiles from JSON
  --ref <file>       compare the result with a reference file
  --check            report only, write nothing (patch)
  --force            continue when a patch misses / the version is unknown
  --no-integrity     leave integrity untouched
  --self-test        alias for selftest
  --out <file>       output file
  -h, --help         show this help

Examples:
  node typora_cracker.js info "D:\\Program Files\\Typora"
  node typora_cracker.js decrypt "D:\\Program Files\\Typora\\resources\\app.asar" atom.js
  node typora_cracker.js patch atom.js --ref atom_crack.js
  node typora_cracker.js crack "D:\\Program Files\\Typora" --out app.cracked.asar
  node typora_cracker.js patch launch.dist.js --version 1.14.15 --ref launch_crack.js
  node typora_cracker.js crack app.asar --version 1.14.15 --out app.cracked.asar
  node typora_cracker.js selftest app.asar`);
}

// ---------------------------------------------------------------------------
// 11. Entry point
// ---------------------------------------------------------------------------

function main() {
  const argv = process.argv.slice(2);
  if (!argv.length || argv[0] === '-h' || argv[0] === '--help' || argv[0] === 'help') {
    help();
    return;
  }

  const cmd = argv[0];
  const { opts, pos } = parseArgs(argv.slice(1));
  if (opts.help) { help(); return; }
  if (opts.rules) {
    const added = loadExtraProfiles(opts.rules);
    console.log('[i] loaded custom version profiles: ' + added.join(', '));
  }

  switch (cmd) {
    case 'info': return cmdInfo(pos, opts);
    case 'decrypt': return cmdDecrypt(pos, opts);
    case 'patch': return cmdPatch(pos, opts);
    case 'repack': return cmdRepack(pos, opts);
    case 'crack': return cmdCrack(pos, opts);
    case 'selftest': return cmdSelftest(pos, opts);
    case 'frida': return cmdFrida(pos, opts);
    default:
      help();
      throw new Error('unknown command: ' + cmd);
  }
}

try {
  main();
} catch (e) {
  console.error('\n[!] ' + (e && e.message ? e.message : e));
  process.exit(1);
}
