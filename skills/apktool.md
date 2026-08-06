---
name: apktool
description: Use this skill whenever a task involves reverse engineering an Android APK, decompiling an app to Smali, decoding APK resources and AndroidManifest.xml, modifying and repackaging/rebuilding an APK, patching SSL/certificate pinning, analyzing obfuscated or malicious Android apps, extracting strings/resources from an .apk, or any use of apktool. Trigger on phrases like "decompile this APK", "reverse engineer the Android app", "decode the APK", "patch SSL pinning", "rebuild the APK", "modify the Smali", "read the AndroidManifest", or any mention of apktool directly — even if the user doesn't name it but the task is Android APK static analysis or repackaging.
---

# Apktool

## What It Is

Apktool reverse-engineers Android APK files: it decodes resources to their near-original form (decompiles `resources.arsc` and binary XML, including `AndroidManifest.xml`) and disassembles the DEX bytecode to **Smali**. It can then rebuild a modified directory back into a working APK — the standard workflow for patching, analysis, and repackaging.

**Check installed:** `apktool --version` (Java-based; requires a JRE — `java -version`)
**No root required.** Apktool is a local static-analysis tool. Installing a *rebuilt* APK on a device/emulator is a separate step and needs the APK re-signed (apksigner/jarsigner) and a device/emulator to run it.

---

## How It Works

1. **Decode** (`apktool d`) — unpacks the APK, disassembles DEX to `smali/`, decodes `resources.arsc` and binary XML to readable `res/` and `AndroidManifest.xml`, and writes an `apktool.yml` recording build metadata.
2. **Inspect / modify** — you edit Smali, resources, or the manifest in the decoded directory.
3. **Build** (`apktool b`) — reassembles Smali to DEX, re-encodes resources, and packages an unsigned APK under `dist/` (or your `-o` path).
4. **Sign** — the rebuilt APK is **unsigned**; Android refuses to install it until signed with `apksigner` (preferred) or `jarsigner` + zipalign.
5. **Frameworks** — for OEM/system APKs that reference a device framework, install it first with `apktool if <framework.apk>` so resources resolve.

**Default behavior** (`apktool d app.apk`): decodes both Smali and resources into a folder named after the APK. Skip pieces with `-s` (no Smali) or `-r` (no resources) for speed or to avoid resource-decode errors.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `apktool <d|b|if> [options] <target>`
- **Privileges:** none. Pure local file processing under a JRE.
- **Output paths:** always set `-o` explicitly so you control where decoded dirs / rebuilt APKs land; add `-f` to overwrite an existing output directory non-interactively.
- **Timeouts:** small apps decode in seconds; large/obfuscated apps with many DEX files can take 1–5 min to decode and similar to rebuild. Resource-heavy rebuilds (aapt) are the slow part.
- **Exit codes:** `0` on success; non-zero on decode/build errors (bad APK, resource-decode failure, missing framework, aapt error). Read stderr — apktool is verbose about what failed.
- **Nothing-found vs failure:** a clean decode that yields few Smali files just means a small app — not a failure. "brut.androlib" exceptions = a real decode/build error (try `-r` to skip resources, or install the framework).
- **Rebuild gotchas:** if a build fails on resources, re-decode with `-r`/`-s` or rebuild with `--use-aapt2`. A rebuilt APK **must be signed** before install — apktool does not sign.
- **Cleanup:** delete the decoded directory and `dist/` when done. Apktool also caches frameworks under `~/.local/share/apktool/framework/` (or `~/apktool/framework/`) — clear if stale.
- **Chain output to:** jadx (Smali is hard to read — use jadx for Java pseudo-source), apksigner/jarsigner + zipalign (sign the rebuild), adb (`adb install`), Frida/objection (dynamic instrumentation), grep/strings over decoded `res/` and Smali for secrets/endpoints.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Full decode (Smali + resources) | `apktool d app.apk -o app_decoded` |
| Decode, overwrite existing dir | `apktool d app.apk -o app_decoded -f` |
| Resources/manifest only (skip Smali) | `apktool d app.apk -s -o app_res` |
| Smali only (skip resource decode) | `apktool d app.apk -r -o app_smali` |
| Rebuild modified dir to an APK | `apktool b app_decoded -o app_patched.apk` |
| Rebuild forcing overwrite | `apktool b app_decoded -o app_patched.apk -f` |
| Rebuild with aapt2 (resource issues) | `apktool b app_decoded --use-aapt2 -o app_patched.apk` |
| Keep files closest to original | add `-m` to decode (aids clean rebuild) |
| Install a device framework | `apktool if framework-res.apk` |
| Rebuild preserving original manifest/META-INF | `apktool b app_decoded -c -o out.apk` |

---

## Subcommands

| Command | Aliases | Purpose |
|---------|---------|---------|
| `d` | `decode` | Decode an APK to Smali + resources |
| `b` | `build` | Rebuild a decoded directory into an APK |
| `if` | `install-framework` | Install a framework APK so resources resolve |
| `empty-framework-dir` | — | Clear the cached framework directory |

---

## Decode (`d`) Options

| Flag | Description |
|------|-------------|
| `-o, --output <dir>` | Output directory for decoded files |
| `-f, --force` | Overwrite an existing output directory |
| `-s, --no-src` | Do **not** disassemble DEX — keep `classes.dex` (faster; resources only) |
| `-r, --no-res` | Do **not** decode resources — keep `resources.arsc` (skip resource-decode errors) |
| `-m, --match-original` | Keep files as close to original as possible (helps byte-faithful rebuilds) |
| `-b, --no-debug-info` | Baksmali without debug info (cleaner diffs) |
| `--only-main-classes` | Only disassemble classes in the root (`Lcom/...`) |
| `-t, --frame-tag <tag>` | Use framework files tagged with `<tag>` |
| `-p, --frame-path <dir>` | Location of framework files |
| `-k, --keep-broken-res` | Keep resources that fail to decode (then fix manually) |

---

## Build (`b`) Options

| Flag | Description |
|------|-------------|
| `-o, --output <file>` | Output APK path (default `dist/<name>.apk`) |
| `-f, --force-all` | Overwrite existing build/output files |
| `-c, --copy-original` | Copy the original `AndroidManifest.xml` and `META-INF` |
| `-d, --debug` | Build in debug mode (adds `debuggable`) |
| `-p, --frame-path <dir>` | Location of framework files |
| `--use-aapt2` | Use aapt2 for resource packing (fixes some rebuild failures) |
| `-a, --aapt <path>` | Use a specific aapt/aapt2 binary |

---

## Common Commands

```bash
# Decode an APK to Smali + decoded resources
apktool d app.apk -o app_decoded

# Decode only resources + manifest (e.g. just to read AndroidManifest.xml)
apktool d app.apk -s -o app_res

# Decode only code, skip resource decoding (avoids arsc errors on weird apps)
apktool d app.apk -r -o app_smali

# ...edit Smali / res / AndroidManifest.xml in app_decoded ...

# Rebuild into a new (unsigned) APK
apktool b app_decoded -o app_patched.apk

# Rebuild with aapt2 if the default build chokes on resources
apktool b app_decoded --use-aapt2 -o app_patched.apk

# Sign the rebuild before install (apktool does NOT sign)
apksigner sign --ks my.keystore app_patched.apk
# or: jarsigner -keystore my.keystore app_patched.apk alias && zipalign -p 4 ...
adb install -r app_patched.apk

# System/OEM APK referencing a device framework — install it first
apktool if framework-res.apk
apktool d SystemUI.apk -o systemui_decoded

# Quick triage: grep decoded output for endpoints / secrets
grep -rniE "http(s)?://|api[_-]?key|secret|password" app_decoded/res app_decoded/smali
```

---

## Caveats

- **Authorization / licensing.** Only reverse-engineer apps you own, are authorized to test, or are otherwise permitted to analyze. Repackaging copyrighted apps may violate license terms and law.
- **Smali ≠ Java.** Apktool produces Smali (Dalvik assembly), not Java source. For readable Java pseudo-source use **jadx**; use apktool when you need to *modify and rebuild*.
- **Rebuilt APKs are unsigned.** Android won't install them until signed (apksigner/jarsigner) and ideally zipaligned. This is a separate, required step.
- **Resource-decode failures are common** on obfuscated/protected apps. Work around with `-r` (skip resources), `-k` (keep broken), or rebuild with `--use-aapt2`.
- **Framework dependencies.** Decoding OEM/system APKs without first installing the matching framework (`apktool if`) produces broken/missing resources.
- **Version sensitivity.** aapt vs aapt2 and apktool version mismatches cause build errors — keep apktool current and try `--use-aapt2` if a rebuild fails.
- Confirm exact flags on the installed version with `apktool --help`, `apktool d --help`, and `apktool b --help`.
