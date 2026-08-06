---
name: jadx
description: Use this skill whenever a task involves decompiling an Android app, reverse engineering an APK or DEX file, reading an app's Java source, analyzing Android malware, extracting secrets/API keys/endpoints from a mobile app, inspecting AndroidManifest.xml, browsing decompiled classes, or any use of jadx or jadx-gui. Trigger on phrases like "decompile this APK", "reverse the Android app", "look at the app's source code", "extract strings from the APK", "find hardcoded secrets in the app", "analyze the manifest", "what does this Android app do", "decompile the DEX", or any mention of jadx/jadx-gui directly — even if not named, when the task is Android APK/DEX decompilation and static analysis.
---

# jadx

## What It Is

jadx is a decompiler that converts Android Dalvik bytecode (`.dex`, and `.apk`/`.aar`/`.zip`/`.jar` containing it) into readable Java source code. It ships as a CLI (`jadx`) for batch/scripted decompilation and a GUI (`jadx-gui`) for interactive browsing, searching, and cross-referencing.

**Check installed:** `jadx --version`
**No root required.** It performs purely local static analysis on files you provide — no device, no privileges, no network.

---

## How It Works

1. **Load input** — point jadx at an `.apk`/`.dex`/`.jar`/`.aar`/`.zip`/`.smali`. For an APK it unpacks the embedded DEX(s) and resources.
2. **Decompile bytecode** — translates Dalvik/Smali to an intermediate representation, then reconstructs Java classes, methods, and control flow.
3. **Decode resources** — by default it also decodes `AndroidManifest.xml` and `res/` (strings, layouts) back to readable form.
4. **Emit output** — CLI writes a source tree (`<out>/sources/`) and resources (`<out>/resources/`); GUI presents a navigable tree with search and "find usage".
5. **Best-effort on hard code** — obfuscated or complex methods may produce mangled names or fall back to commented Smali/error stubs.

**Default behavior** (`jadx <file>`): decompiles to a directory named after the input (or `-d <dir>`), writing both Java sources and decoded resources. The GUI (`jadx-gui <file>`) opens the same analysis interactively.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `jadx <input> -d <outdir>` for headless/scripted use. **Use the CLI, not `jadx-gui`**, in the agent: the GUI is interactive and will block. Then grep/Read the emitted `<outdir>/sources/` tree.
- **Privileges:** none.
- **Timeouts:** small APKs decompile in seconds; large/obfuscated apps (multi-DEX, big games) can take minutes and a lot of RAM. Add `-j <threads>` to parallelize; bound very large jobs. If it stalls on heavy code, `--no-debug-info` and limiting with `--no-res` speed it up.
- **Exit codes:** `0` = completed (even with per-method decompile errors); non-zero = fatal error (unreadable/corrupt input, bad args). jadx is resilient — partial failures are reported inline as comments, not as a non-zero exit.
- **Nothing-found vs failure:** an empty or tiny `sources/` tree usually means the input had no DEX (e.g. a split/resources-only APK, or a native-code app) — not a tool failure. Per-class `// JADX ERROR` / `// Decompilation failed` comments mean that method couldn't be reconstructed (often obfuscation), while the rest succeeded.
- **Output for parsing:** decompiled Java lands under `<outdir>/sources/`; decoded manifest/resources under `<outdir>/resources/`. Grep this tree for secrets (`apikey`, `password`, `http`, `secret`, base64), endpoints, and permissions.
- **Cleanup:** only the output directory is written; remove it for a clean slate. No target/device state.
- **Chain output to:** grep/ripgrep (hunt hardcoded secrets, URLs, crypto keys), apktool (Smali-level analysis or repackaging where jadx errors out), frida/objection (dynamic follow-up), and manual review of `AndroidManifest.xml` (exported components, permissions, debuggable flag).

---

## Decision Tree — Pick Your Command

| Goal | Command pattern |
|------|----------------|
| Decompile an APK to Java | `jadx app.apk -d out/` |
| Decompile a raw DEX | `jadx classes.dex -d out/` |
| Interactive browse / search | `jadx-gui app.apk` (human use) |
| Export as a Gradle project | `jadx app.apk -e -d project/` |
| Skip resources (faster, code only) | add `--no-res` |
| Code only, keep binary XML | add `-r` / `--no-res` |
| Decode only resources, no Java | `--no-src` (or `-s`) |
| Speed up large APK | `-j <threads>` (and `--no-debug-info`) |
| Deobfuscate mangled names | add `--deobf` |
| Fall back to Smali on errors | `--show-bad-code` |
| Export to a chosen dir | `-d <outdir>` |

---

## Common CLI Options

| Flag | Description |
|------|-------------|
| `-d <dir>` / `--output-dir` | Output directory for sources + resources |
| `-ds <dir>` / `--output-dir-src` | Output directory for Java sources only |
| `-dr <dir>` / `--output-dir-res` | Output directory for resources only |
| `-r` / `--no-res` | Do not decode resources (skip `res/`, manifest stays raw) |
| `-s` / `--no-src` | Do not decompile sources (resources only) |
| `-e` / `--export-gradle` | Export as an Android Gradle project structure |
| `-j <n>` / `--threads-count` | Number of decompilation threads |
| `--deobf` | Enable deobfuscation of obfuscated names |
| `--deobf-min <n>` / `--deobf-max <n>` | Min/max name length to deobfuscate |
| `--show-bad-code` | Emit inconsistent/partly-failed code instead of dropping it |
| `--no-debug-info` | Ignore debug info (faster, sometimes cleaner) |
| `--no-imports` | Write fully-qualified names instead of import statements |
| `--no-inline-anonymous` | Don't inline anonymous classes |
| `--escape-unicode` | Escape non-ASCII chars in strings |
| `--log-level <level>` | `quiet`/`progress`/`error`/`warn`/`info`/`debug` |
| `-v` / `--verbose` | Verbose log output |
| `--version` | Print version |
| `-h` / `--help` | Full option list |

> Flag names are stable across recent jadx 1.x but a few vary by version — confirm with `jadx --help`.

---

## Output Layout

After `jadx app.apk -d out/`:

| Path | Contents |
|------|----------|
| `out/sources/` | Decompiled Java, packaged by namespace (e.g. `com/example/...`) |
| `out/resources/` | Decoded resources |
| `out/resources/AndroidManifest.xml` | Readable manifest — permissions, components, `debuggable`/`exported` flags |
| `out/resources/res/values/strings.xml` | App string resources (often leaks endpoints/keys) |
| `out/resources/assets/` | Bundled assets (configs, JS, certs) |

The manifest and `strings.xml` are the highest-value first reads for a security review.

---

## Static-Analysis Hunting (post-decompile)

```bash
# Decompile, then grep the source tree for common secrets/endpoints
jadx app.apk -d out/
grep -rniE 'api[_-]?key|secret|password|token|authorization' out/sources/
grep -rniE 'https?://[a-z0-9.-]+' out/sources/ out/resources/
grep -rniE 'BEGIN (RSA|EC|PRIVATE) KEY|-----BEGIN' out/
# Review manifest for attack surface
grep -niE 'exported="true"|debuggable="true"|uses-permission' out/resources/AndroidManifest.xml
```

> Use the project's Grep tool over `out/sources/` rather than shelling out where possible.

---

## Common Commands

```bash
# Standard APK decompile to a Java source tree
jadx app.apk -d out/

# Decompile a raw DEX
jadx classes.dex -d out/

# Interactive GUI (human analyst — do NOT use in headless agent flows)
jadx-gui app.apk

# Faster: code only, skip resource decoding, 8 threads
jadx app.apk -d out/ --no-res -j 8

# Resources/manifest only (no Java)
jadx app.apk -d out/ --no-src

# Deobfuscate mangled names from an obfuscated app
jadx app.apk -d out/ --deobf

# Keep partially-failed methods as Smali fallback instead of dropping them
jadx app.apk -d out/ --show-bad-code

# Export as a Gradle project for re-import into Android Studio
jadx app.apk -e -d project/

# Multi-DEX APK with verbose logging
jadx app.apk -d out/ -v
```

---

## Caveats

- **Only decompile apps you are authorized to analyze.** Reverse engineering may breach license terms or law depending on jurisdiction and ownership — stay within engagement scope (ATT&CK T1027.001 context).
- **Decompilation is lossy.** jadx reconstructs readable Java but not the original source — comments, generics, and some control flow are approximations; obfuscated apps yield mangled names (`a`, `b`, `c`) even with `--deobf`.
- **Per-method failures are normal.** `// JADX ERROR` / `Decompilation failed` comments mark methods it couldn't reconstruct (heavy obfuscation, exotic bytecode) — the rest of the class is still valid. Fall back to apktool Smali for those.
- **No native code.** jadx decompiles Dalvik bytecode only — logic in `.so`/JNI/NDK libraries is invisible; use Ghidra/IDA for native blobs.
- **`jadx-gui` blocks** — it's interactive; never launch it from an automated agent flow. Use the CLI and parse the output tree.
- **Large/obfuscated APKs are memory-hungry** and slow; raise the JVM heap (`JAVA_OPTS`/`-Xmx`) if it OOMs, and consider `--no-res`/`--no-debug-info` to lighten the job.
- **Resources may be packed/encrypted.** Some apps ship encrypted assets or load DEX at runtime (packers); the static tree won't show dynamically loaded code.
