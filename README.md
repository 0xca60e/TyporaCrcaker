# typora_cracker.js

An all-in-one tool for Typora's `app.asar`: **decrypt / patch / repack / one-shot crack**, supporting two entirely different technical paths.

| Typora version | Form of the application code | Handling |
|---|---|---|
| 0.9.x – 1.9.x | Encrypted `atom.js` (Base64 text) | AES-CBC decryption → text patch → re-encrypt and repack |
| 1.10.x – 1.14.x | `atom.compiled.dist.jsc` (V8 bytecode, opaque) | Leave the bytecode untouched; inject a loader hook into `launch.dist.js` to take over at runtime |

A single-file script with zero third-party dependencies.

---

## Requirements

- **Node.js** (18 LTS or later recommended; 14 minimum; uses `String.raw`, `fs/promises`, and related APIs).
- Only Node.js built-in modules are used: `fs`, `path`, `os`, `crypto`, `module`. **No `npm install` needed**.
- Optional: scripts emitted by the `frida` subcommand run on [Frida](https://frida.re/) 16.x / 17.x (the script is compatible with both major versions).

---

## Usage

### Quick start

```bash
# 1) Inspect the target: version, matched profile, and entry structure
node typora_cracker.js info "D:\Program Files\Typora"

# 2) One-shot crack (writes app.cracked.asar to the current directory)
node typora_cracker.js crack "D:\Program Files\Typora" --out app.cracked.asar

# 3) Back up and replace manually (the tool never touches files in the installation directory)
copy "D:\Program Files\Typora\resources\app.asar" app.asar.bak
copy app.cracked.asar "D:\Program Files\Typora\resources\app.asar"
```

### Command reference

| Command | Description |
|---|---|
| `info <asar\|install dir>` | Show the asar size, version source, matched version profile, and entry list |
| `decrypt <asar\|install dir\|atom.js> [out.js]` | Extract plaintext `atom.js`; on 1.10.x+ export `launch.dist.js` instead |
| `patch <origin.js> [out.js]` | Patch the plaintext; on 1.10.x+ inject a loader hook into `launch.dist.js` |
| `repack <asar> <atom.js\|launch.dist.js>` | Replace an entry with the given content and repack (`atom.js` is encrypted automatically) |
| `crack <asar\|install dir> [--out f]` | One-shot: decrypt/inject → patch by version → repack |
| `selftest <asar>` | Container rebuild self-test; output must be byte-identical |
| `frida [out.js]` | Emit a Frida script that dumps the plaintext |

Common examples:

```bash
# Decrypt only and check that the plaintext looks valid
node typora_cracker.js decrypt "D:\Program Files\Typora\resources\app.asar" atom_origin.js

# Patch only and check whether every rule matched (no file written)
node typora_cracker.js patch atom_origin.js --check

# Regression check: byte-compare against the output of a previous run with the same rules
node typora_cracker.js patch atom_origin.js --ref atom_from_last_run.js --check

# Re-encrypt and repack using your own plaintext
node typora_cracker.js repack app.asar.original atom_origin.js --out app.repacked.asar

# Force a specific version / key / layout
node typora_cracker.js crack app.asar --version 1.9.5 --key <hex> --layout trailingByte

# 1.14.x: patch launch.dist.js directly
node typora_cracker.js patch launch.dist.js --version 1.14.18 --check

# Container self-test (the rebuilt file should be byte-identical to the original)
node typora_cracker.js selftest app.asar
```

### Options

| Option | Description |
|---|---|
| `--version <v>` | Set the version explicitly, skipping auto-detection from `package.json` |
| `--key <hex>` | Set the AES key (16 / 24 / 32 bytes, i.e. 32 / 48 / 64 hex characters) |
| `--layout <name>` | Data layout: `trailingByte` / `derivedWhole` / `ivPrefix` |
| `--iv <hex\|zero>` | Specify the IV manually when repacking; by default, reuse the IV derived from the original asar |
| `--prefix <str>` | Known plaintext of the first block; default `"module.exports= "` |
| `--main-node <f>` | Point at `main.node` (by default searched under `app.asar.unpacked`) |
| `--scan` | Scan `main.node` for the key with a sliding 32-byte window at 1-byte steps (slow) |
| `--no-extract` | Do not extract the key from `main.node`; use only the built-in table / `--key` |
| `--patch-set <n>` | Force a patch rule set: `auto` / `generic` / `launch` |
| `--generic` | Apply heuristic patches when the version is unknown |
| `--rules <file>` | Append version profiles from JSON (see below) |
| `--ref <file>` | Byte-compare the patch result with a reference file and fail on any mismatch (for regression; this tool's length-preserving patches differ from third-party cracks and usually will not match them exactly) |
| `--check` | `patch` reports only and writes no file (the exit code indicates whether all rules matched) |
| `--force` | Continue even if a required patch misses or the version is unknown |
| `--no-integrity` | Do not update the asar's `integrity` field when repacking |
| `--self-test` | Alias for `selftest` |
| `--out <file>` | Output file |
| `-h, --help` | Show help |

### Built-in version profiles and patch rules

`PROFILES` segments versions by `key` / layout / patch mode; the first match takes effect:

| Version range | Layout | Patch rule set |
|---|---|---|
| `0.9.x` – `1.0.x` | `trailingByte` | `generic` (heuristic) |
| `1.2.x` | `derivedWhole` | `auto` |
| `1.3.x` | `trailingByte` | `auto` |
| `1.4.x` – `1.6.x` | `trailingByte` | `auto` |
| `1.7.x` – `1.9.x` | `trailingByte` | `auto` |
| `1.10.x` – `1.14.x` | — (no `atom.js`) | `launch` (loader hook) |

Version ranges with identical fields share a single regex; a new version needs no code change as long as its key and layout fall within an existing range.

The three rule sets:

- **`auto`** (1.2.x – 1.9.x): structure-driven and strictly length-preserving; only the watermark block and `startL` are modified.
- **`generic`** (0.9.x – 1.0.x / unknown versions): regex heuristics that rewrite license return values; partial failures are tolerated.
- **`launch`** (1.10.x+): leaves the bytecode untouched and injects a loader hook into `launch.dist.js`.

### Adding a new or unknown version

JSON accepted by `--rules`:

```json
{
  "1.2.99": {
    "match": "^1\\.2\\.99$",
    "key": "<64 hex characters>",
    "layout": "derivedWhole",
    "patches": [
      {
        "name": "Example: force getHasLicense to true",
        "find": "getHasLicense:\\(\\)=>[A-Za-z_$][\\w$]*",
        "replace": "getHasLicense:()=>!0",
        "flags": "g",
        "all": true
      }
    ]
  }
}
```

- If `match` is omitted, `^<id>$` is used.
- `find` / `replace` / `flags` inside `patches` are passed to `RegExp`; `all`, `optional`, and `done` are optional (`done` is a string containing a function expression such as `"(src) => /.../.test(src)"`, used for idempotency checks).
- If `patches` is omitted, that version falls back to `generic`.

---

## How it works

### 1. The asar container

Typora's `resources/app.asar` is a standard Electron asar archive with a very simple structure:

```
offset 0   uint32  4                  (always 4)
offset 4   uint32  headerBufLen       (= 4 + payloadLen)
offset 8   uint32  payloadLen         (= 4 + jsonLen + alignment padding)
offset 12  uint32  jsonLen            (byte length of the header JSON)
offset 16  bytes   JSON header        (files tree; each entry's offset/size/integrity)
following          data area          (entry contents packed tightly in offset order)
```

The tool parses this layer (`parseAsar`) to obtain each entry's `offset` / `size` / `unpacked` / `integrity`. When repacking, it re-lays out the data area in the original offset order and rewrites size/offset instead of unpacking everything and recompressing — as a result, untouched entries have zero byte drift (`selftest` verifies exactly this).

### 2. The atom.js encryption scheme

In 1.2.x – 1.9.x, `atom.js` stores a **single line of Base64 text** that decodes to AES-CBC ciphertext:

| Layout | Structure | IV source |
|---|---|---|
| `trailingByte` | `ciphertext ‖ 1-byte trailer` | derived from the first block |
| `derivedWhole` | `ciphertext` | derived from the first block |
| `ivPrefix` | `16-byte IV ‖ ciphertext` | taken directly from the first 16 bytes |

"Derived from the first block" is the key to this scheme: **the IV is not stored separately** but computed from a known plaintext prefix:

```
IV = AES-ECB-Decrypt(key, C1) XOR prefix16
```

Here `prefix16` defaults to the first 16 bytes of `"module.exports= "`, and `C1` is the first ciphertext block. Given the key and the start of the plaintext, the IV can be computed — which is why decryption needs a `--prefix` option (in some patched packages the 16th byte is `\t`; the tool uses the asar's `integrity.hash` to automatically select the correct one of the two variants).

After decryption, three checks are performed: plaintext length ≥ 1000, printable-character ratio > 0.9, and a `module.exports` prefix. On repack, the final block is PKCS#7-unpadded / re-padded.

### 3. Where does the key come from

Candidate keys are tried in priority order (`candidateKeys`):

1. Explicitly supplied with `--key`;
2. The key from the matched version profile;
3. The built-in key table (fallback when version detection is wrong);
4. **Extracted from `main.node`**: scan x86 machine code for the "immediate assembly" pattern `mov dword ptr [rbp/rsp+disp], imm32`; concatenate 8 dwords with consecutive `disp` values (step 4) in ascending address order into a 32-byte key, and quickly discard wrong candidates by checking whether the second plaintext block is printable;
5. `--scan`: linearly scan `main.node` with a 32-byte window.

Each candidate key is tried against every possible layout, stopping on the first hit, so **versions and keys do not need to be hard-coupled**.

### 4. What the patches do

The `auto` rule set makes only two text edits, and **strictly preserves byte length**:

1. **Blank the UNREGISTERED watermark block**: locate `if(!document.querySelector(".<variable>")){ ...document.body.appendChild/insertBefore(watermark)... }`, balance braces first (skipping strings, template literals, regexes, and comments), and replace the whole block with an **equal-length run of spaces**.
2. **Force `hasL=true` in `startL`**: insert `flag=true,` into the `console.log("[watch L]"), f(e), await g(), ...` sequence. To avoid changing the length, first shorten the debug log text; if that is not enough, drop the first log; finally pad with spaces.

Why length preservation matters: the ciphertext length and all entry offsets inside the asar remain completely unchanged, so the repacked archive stays as close to the original as possible, avoiding brittle approaches such as hard-coding padding lengths per version.

The rule runner supports two forms — `apply(src)` for custom replacements (used by the two structural patches above) and `re + to` regex replacement (used by `generic`) — and uses `done(src)` for idempotency checks: a patch that has already been applied is marked `skip` on a second run, so the whole `patch` / `crack` flow is idempotent.

### 5. Repacking and integrity verification

The `rebuildAsar` workflow:

1. Deep-copy the header, collect all non-`unpacked` entries, and sort them by original `offset`;
2. Write each entry to the data area in turn, updating `size` / `offset` accordingly (preserving whether `offset` was a number or a string in the original header);
3. If an entry carries `integrity`, recompute `sha256` from its **logical content** (plaintext for `atom.js`, not the stored Base64) and write it back to `hash` and the single-entry `blocks` (multi-block integrity is skipped with a warning);
4. Reassemble `4|headerLen|payloadLen|jsonLen + JSON + data area`, then perform read-back verification: re-parse the output and read every entry back; it must match exactly what was written.

`selftest` uses the same rebuild logic but **modifies no content and no integrity**, demonstrating that parsing + rebuilding is itself lossless (exit code 0 with byte-identical output).

### 6. 1.10.x+: the loader hook

From 1.10 onward, the application code becomes `atom.compiled.dist.jsc` (V8 bytecode): there is no `atom.js` to decrypt and no text that can be patched in place. The tool instead inserts an IIFE into `launch.dist.js` (the V8 loader) just before the trailing `require("./*.jsc")`:

- Embed the **original loader's bytes** as base64 in `PRISTINE_LAUNCH`; the hook intercepts `fs/promises.readFile` so the loader's self-check sees the original content;
- Wrap `Module._extensions[".jsc"]` so the bytecode still loads normally;
- Take over the license chain: an in-memory license store, synthesized `crypto.publicDecrypt` results, and fake license network responses;
- Capture the fingerprint from the app itself (the first 10 base64 characters of `sha256(machineId + "typora")`) to construct a valid device identifier;
- On Linux, additionally pre-seed the fingerprint-named license JSON database.

Because the hook stores the original text, repeated runs **restore it first and then regenerate**, so `crack` is idempotent even for packages that already contain the hook.

### 7. Dynamic fallback: Frida

When every static approach fails, the `frida` command generates a runtime script:

```bash
# The script goes to stdout; the argument is the path where the script dumps the plaintext
node typora_cracker.js frida dump_atom.js > dump_script.js

frida -f "D:\Program Files\Typora\Typora.exe" -l dump_script.js
# Or attach (it must be attached before decryption occurs, otherwise nothing is captured)
frida -p <PID> -l dump_script.js
```

The idea is to intercept, at the N-API boundary, strings that are **≥ 1000 characters and start with `module.exports`**, and dump them to disk — after `main.node` finishes decrypting `atom.js`, it must hand the plaintext to the JS engine, making this the last unavoidable point where the plaintext appears. The script accommodates the differences in exported functions between Frida 16 and 17.

---

## Disclaimer

THIS PROJECT, S INTENDED FOR LEARNING ONLY. PLEASE RESPECT THE COPYRIGHT OF Typora.
