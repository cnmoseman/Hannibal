---
name: cobalt-strike-malleable-c2
description: >
  Use this skill whenever a task involves Cobalt Strike Malleable C2 profile design, c2-profile
  syntax, http-get / http-post / http-stager block configuration, data transform language
  (base64, netbios, mask, prepend, append), sleeptime / jitter tuning, useragent spoofing,
  c2lint validation, traffic shaping for authorized red-team engagements, domain fronting
  profile configuration, profile OPSEC review, or understanding how Beacon's network indicators
  and in-memory footprint are controlled. Also relevant when discussing why default Cobalt Strike
  profiles are detectable by EDR/NDR and how defenders can fingerprint C2 infrastructure.
---

# Cobalt Strike — Malleable C2 Profiles

> **Scope**: Cobalt Strike is commercial, licensed software (HelpSystems / Fortra). It is
> **not installed in Hannibal** and these commands are **never runnable here**. This skill is
> reference knowledge for authorized engagements and defensive detection work only.

---

## What Malleable C2 Is

Malleable C2 is Cobalt Strike's domain-specific language for controlling every observable
network and memory indicator produced by a Beacon implant. Without a custom profile, Beacon
uses hard-coded defaults that are trivially detected by any mature NDR or EDR product — the
default URIs, User-Agent, and response structures are published and widely signatured.

A profile lets an operator shape:
- **Network traffic** — URIs, headers, cookies, bodies, staging URLs, TLS certificate fields
- **In-memory artifacts** — PE header stomping, reflective loader metadata, `stage {}` block
- **Post-exploitation behavior** — process injection method, spawn-to process, job naming

Defensive takeaway: any Cobalt Strike deployment *not* using a custom profile stands out
immediately. Hunting for the default `checksum8`-valid URIs or the `X-Forwarded-For` header
bleed is a reliable initial indicator.

---

## Profile Structure

A `.profile` file is a plain-text DSL file loaded at Team Server startup with `--profile`.

```
# Global options (key-value at top level)
set sleeptime "5000";
set jitter     "20";
set useragent  "Mozilla/5.0 ...";

# Communication blocks
http-get  { ... }
http-post { ... }
http-stager { ... }

# Sub-blocks
http-config { ... }
https-certificate { ... }
stage       { ... }
process-inject { ... }
post-ex     { ... }
```

All string values are double-quoted; statements end with `;`. Blocks use `{}`.

---

## Global Options

| Option | Purpose |
|---|---|
| `sleeptime` | Beacon callback interval in **milliseconds** (e.g. `"60000"` = 1 min) |
| `jitter` | Percent jitter applied to sleeptime (0–99); adds ±N% randomness |
| `useragent` | HTTP User-Agent string sent by Beacon |
| `host_stage` | `"true"` / `"false"` — whether the Team Server hosts the payload stager |
| `ssl` | `"true"` to enable HTTPS for the listener |
| `sample_name` | Label for c2lint output only; no operational effect |
| `data_jitter` | Appends 0–N random bytes of junk to response bodies |
| `headers_remove` | Comma-separated list of response headers to strip |
| `tcp_frame_header` | Prepended bytes on TCP pivot channels |
| `smb_frame_header` | Prepended bytes on SMB pivot channels |
| `pipename` | Named pipe pattern for SMB Beacons (supports `####` wildcards) |

---

## HTTP Communication Blocks

Each block has a `client {}` sub-block (Beacon → Team Server) and a `server {}` sub-block
(Team Server → Beacon). Both sides must be internally consistent — transforms stack and must
reverse cleanly.

| Block | Purpose |
|---|---|
| `http-get` | Beacon checks in and retrieves taskings |
| `http-post` | Beacon posts output / results back |
| `http-stager` | Used only when `host_stage "true"` to deliver the full payload |

Key clauses inside `client {}`:

| Clause | What it sets |
|---|---|
| `uri` | Request path(s); multiple values are round-robin'd |
| `header` | Adds a request header |
| `parameter` | Adds a query-string parameter |
| `metadata` | Where Beacon's session metadata is placed (cookie / header / uri-append / body) |
| `id` | Where the session ID goes in http-post |
| `output` | Where task output is placed in the POST body |

```c2profile
http-get {
    set uri "/api/v1/status /cdn/assets/check";

    client {
        header "Accept" "text/html,application/xhtml+xml";
        header "Accept-Language" "en-US,en;q=0.9";

        metadata {
            base64url;
            prepend "session=";
            header "Cookie";
        }
    }

    server {
        header "Content-Type" "application/json";
        header "Cache-Control" "no-cache";

        output {
            base64url;
            print;
        }
    }
}
```

---

## Data Transform Language

Transforms convert Beacon data (metadata, output) to/from a wire-safe format. Transforms in
`client {}` **encode**; the mirrored transforms in `server {}` must **decode** in reverse order.

| Transform | Description |
|---|---|
| `base64` | Standard Base64 encode/decode |
| `base64url` | URL-safe Base64 (replaces `+/` with `-_`) |
| `netbios` | NetBIOS encoding — maps bytes to `a`–`p` nibbles |
| `netbiosu` | NetBIOS uppercase variant |
| `mask` | XOR with a 4-byte random key prepended to output |
| `prepend "str"` | Prepend literal string |
| `append "str"` | Append literal string |
| `header "name"` | Place in / read from named HTTP header |
| `parameter "name"` | Place in / read from query-string parameter |
| `uri-append` | Append to the URI path |
| `print` | Terminate the transform chain (write to/read from body) |

Transforms are applied top-to-bottom (encode) and must be listed bottom-to-top (decode) in the
mirrored block. Mismatched transforms cause Beacon decoding failures that appear as silent
check-in drops.

---

## Profile Sub-blocks

| Block | What it tunes |
|---|---|
| `http-config {}` | Global HTTP response headers added to all server responses; `set trust_x_forwarded_for` for CDN traversal |
| `https-certificate {}` | Self-signed cert fields (CN, O, C, validity) or `keystore` path for a real cert |
| `code-signer {}` | Authenticode signing for payloads (requires a cert) |
| `stage {}` | In-memory Beacon PE: `set stomppe`, `set checksum`, `set compile_time`, `set name`, `set rich_header`, `transform-x86/x64 { ... }` for reflective loader transforms |
| `process-inject {}` | Injection technique — `set startrwx`, `set userwx`, `set bof_allocator`, `execute { ... }` block controls injection primitives |
| `post-ex {}` | Spawn-to process (`set spawnto_x86/x64`), job obfuscation (`set obfuscate`), keylogger method, screenshot method |

See the **cobalt-strike-opsec-evasion** skill for injection/post-ex specifics.

---

## c2lint & Validation

`c2lint` is the profile validator shipped with Cobalt Strike:

```bash
# Run on the Team Server host (NOT Hannibal)
./c2lint /path/to/custom.profile
```

Common errors and their causes:

| Error | Likely cause |
|---|---|
| `Could not find metadata transform` | Missing `metadata {}` block in `http-get client {}` |
| `Transform mismatch` | Encode/decode transform order not mirrored |
| `Unknown option` | Typo in option name or unsupported CS version keyword |
| `uri checksum failed` | URI strings must pass the checksum8 algorithm unless `set uri_checksum "false"` |
| `Stager disabled` | Referenced `http-stager` but `host_stage` is `"false"` |

Always lint before deploying. A profile that passes c2lint will load; a profile that fails
will cause the Team Server to abort on startup.

---

## OPSEC & Profile Sources

**Never ship default profiles.** Cobalt Strike's built-in default is heavily signatured across
all major NDR vendors (Snort, Zeek, Darktrace, ExtraHop). Default URIs (`/submit.php`),
default User-Agent, and the `checksum8` URI pattern are IOCs in public threat intel.

Profile OPSEC principles for authorized engagements:

- **Match a real CDN or SaaS application** the target org already trusts — same URIs, headers,
  TLS fingerprint, and response body patterns as that service's legitimate traffic.
- **Jitter realism** — humans don't poll at exactly 60-second intervals; 20–40% jitter is more
  believable than 0%.
- **TLS fingerprint** — JA3/JA4 fingerprinting will catch a default Go/Java TLS handshake.
  Use a profile with `https-certificate` and consider a redirector with a valid cert.
- **Staging** — disable staging (`host_stage "false"`) for operational use; staged payloads
  expose more indicators.
- **Header order** — browsers send headers in deterministic order; HTTP/2 pseudo-headers are
  ordered. Inconsistency is a fingerprint.

**Public profile repositories and generators** (for reference; evaluate each for your target
environment before use): `bc-security/malleable-c2-profiles` (GitHub), the
`SourcePoint` profile generator, and `Cobalt Strike Community Kit` samples. Always customise
rather than copy verbatim.

---

## Annotated Example

The following snippet is illustrative of structure — it is intentionally generic and is not
a turnkey evasion profile.

```c2profile
# ---- global ----
set sleeptime  "30000";     # 30-second callback
set jitter     "25";        # ±25% randomness
set useragent  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";
set host_stage "false";     # stageless payload
data_jitter    "50";        # pad responses with up to 50 random bytes

# ---- HTTP GET (tasking retrieval) ----
http-get {
    set uri "/search /index.php /api/check";

    client {
        header "Accept"          "*/*";
        header "Accept-Encoding" "gzip, deflate";

        metadata {
            base64url;          # encode session metadata
            prepend "q=";       # looks like a query value
            parameter "q";      # put it in ?q=
        }
    }

    server {
        header "Content-Type" "application/json";
        header "X-Request-ID" "placeholder";

        output {
            base64url;          # task data encoded
            print;              # write to body
        }
    }
}

# ---- HTTP POST (result exfil) ----
http-post {
    set uri "/submit /api/update";

    client {
        header "Content-Type" "application/x-www-form-urlencoded";

        id {
            base64url;
            parameter "sid";    # session id in query param
        }

        output {
            base64url;
            print;              # results in POST body
        }
    }

    server {
        header "Content-Type" "application/json";

        output {
            base64url;
            print;
        }
    }
}
```

---

## ATT&CK Mapping

| Technique | ID | Notes |
|---|---|---|
| Application Layer Protocol: Web Protocols | T1071.001 | HTTP/S C2 traffic shaped by profile |
| Data Obfuscation | T1001 | Transform language obscures Beacon data |
| Data Encoding | T1132 | base64, netbios, mask transforms |
| Encrypted Channel | T1573 | TLS via `https-certificate` block |
| Proxy | T1090 | Redirectors fronting the Team Server |
| Dynamic Resolution | T1568 | Domain fronting configurations |
| Obfuscated Files or Information | T1027 | `stage {}` PE stomping, rich header removal |
