---
name: cewl
description: Use this skill whenever a task involves building a custom/target-specific wordlist by spidering a website, generating a password or username candidate list from a site's content, harvesting words/emails/metadata from web pages for a dictionary attack, creating a hashcat/john wordlist tailored to an organization, or any use of cewl (Custom Word List generator). Trigger on phrases like "build a wordlist from their website", "scrape words for a password list", "make a custom dictionary", "spider the site for words", "generate a wordlist from the target", "harvest emails from the site", or any mention of cewl directly — even if the user doesn't name cewl explicitly but the task is generating a bespoke wordlist from web content for password attacks.
---

# CeWL

## What It Is

CeWL (Custom Word List generator) is a Ruby spider that crawls a target website to a given depth, extracts the unique words it finds, and writes them out as a wordlist tailored to that organization — ideal for password/username dictionary attacks where users pick passwords related to their own site. It can also harvest email addresses and document metadata.

**Check installed:** `cewl --version` (or `which cewl`)
**No root required.** CeWL is an unauthenticated web crawler; it sends ordinary HTTP/HTTPS requests as any user. Crawling itself is "active" against the target web server but uses no privileged operations.

---

## How It Works

1. **Spider** — CeWL requests the start URL and follows links, recursing up to `--depth` (default 2) levels, staying on the target host by default.
2. **Extraction** — it strips HTML and tokenises page text, collecting unique words at or above `--min_word_length` (default 3).
3. **Optional harvesting** — with `-e` it also pulls email addresses; with `-a`/`--meta` it extracts author/metadata from linked documents (PDF/Office) via exiftool-style parsing.
4. **Filtering** — words below the minimum length are dropped; `--with-numbers` keeps tokens containing digits that are otherwise excluded.
5. **Output** — the deduplicated word list is printed to stdout or written to `-w <file>`, one word per line; counts available with `-c`.

**Default behavior** (`cewl <url>`): spiders the URL to depth 2, collecting words of 3+ characters from the same host, and prints them to stdout (no email/metadata harvesting unless requested).

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `cewl [options] <url>`. The URL is the final positional argument. Always set `-w <file>` so the list is captured for downstream tools.
- **Privileges:** none required; runs as any user.
- **Timeouts:** depth and site size dominate runtime. Depth 1–2 on a small site ~seconds–1 min; depth 3+ or a large site can run many minutes. Keep `-d` low (≤3) and consider `--offset`/depth limits to avoid runaway crawls; bound with an external timeout on big targets.
- **Exit codes:** `0` on success; non-zero on a hard error (unreachable host, bad URL, TLS failure). An empty/short wordlist with exit `0` is a legitimate result (sparse site), not a crash.
- **Nothing-found vs failure:** a tiny wordlist means the site has little text or the crawl was shallow — increase `-d` or lower `-m`. A connection/SSL error prints to stderr; use `--no-ssl-verify`... (CeWL passes through to Ruby's HTTP — if TLS validation blocks it, confirm the option name with `cewl --help`) or proxy via `--proxy_host`.
- **Cleanup:** CeWL writes only the output file you specify; no target-side state. Nothing to clean beyond your own `-w` file.
- **Chain output to:** `hashcat`/`john` (use the list as `-a 0` dictionary, ideally with a rules file like `best64.rule`), `hydra`/`medusa`/`crackmapexec` (online password spraying), `ffuf`/`gobuster` (as a content/parameter wordlist), and combine the `-e` email output with username-based attacks.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Basic wordlist from a site | `cewl <url> -w words.txt` |
| Deeper crawl | `cewl <url> -d 3 -w words.txt` |
| Only longer words (better passwords) | `cewl <url> -m 6 -w words.txt` |
| Keep words containing numbers | `cewl <url> --with-numbers -w words.txt` |
| Harvest email addresses | `cewl <url> -e -w words.txt` (emails printed/grouped) |
| Pull document metadata (authors) | `cewl <url> -a -m 5 -w words.txt` |
| Show a count next to each word | `cewl <url> -c -w words.txt` |
| Convert everything to lowercase | `cewl <url> --lowercase -w words.txt` |
| Authenticated area (basic auth) | `cewl <url> --auth_type basic --auth_user u --auth_pass p` |
| Through a proxy | `cewl <url> --proxy_host 127.0.0.1 --proxy_port 8080` |
| Spoof the User-Agent | `cewl <url> -u "<agent string>"` |
| Be quiet (errors only) | add `--quiet` |

---

## Options Reference

> Confirm exact long-option spelling on the installed build with `cewl --help` — some flags differ between CeWL versions.

### Crawl scope
| Flag | Description |
|------|-------------|
| `-d, --depth <n>` | Spider depth (default 2) |
| `-o, --offsite` | Allow the spider to visit other (offsite) hosts |
| `--exclude <file>` | List of URL paths to exclude from the crawl |
| `--allowed <regex>` | Regex of permitted URLs to follow |

### Word extraction
| Flag | Description |
|------|-------------|
| `-m, --min_word_length <n>` | Minimum word length (default 3) |
| `--with-numbers` | Include words that contain numbers |
| `--lowercase` | Lowercase all parsed words |
| `-c, --count` | Show the count of times each word appears |
| `--convert-umlauts` | Convert accented/umlaut characters |

### Extra harvesting
| Flag | Description |
|------|-------------|
| `-e, --email` | Also collect email addresses |
| `--email_file <file>` | Write harvested emails to a separate file |
| `-a, --meta` | Extract metadata (author etc.) from linked documents |
| `--meta_file <file>` | Write metadata to a separate file |
| `--meta-temp-dir <dir>` | Temp dir for downloaded documents during meta extraction |

### HTTP / auth / output
| Flag | Description |
|------|-------------|
| `-w, --write <file>` | Write the wordlist to a file (one word per line) |
| `-u, --ua <agent>` | Custom User-Agent string |
| `-v, --verbose` | Verbose progress |
| `--quiet` | Suppress non-essential output |
| `-H, --header "<H: v>"` | Add a custom HTTP header |
| `--auth_type <basic\|digest>` | HTTP auth type |
| `--auth_user <user>` | HTTP auth username |
| `--auth_pass <pass>` | HTTP auth password |
| `--proxy_host <host>` | Proxy hostname |
| `--proxy_port <port>` | Proxy port |
| `--proxy_username <user>` | Proxy username |
| `--proxy_password <pass>` | Proxy password |

---

## Common Commands

```bash
# Basic — wordlist from the target homepage (depth 2)
cewl http://example.com -w wordlist.txt

# Deeper crawl, only words 6+ chars (stronger password candidates)
cewl http://example.com -d 3 -m 6 -w wordlist.txt

# Keep words containing digits (e.g. Summer2024)
cewl http://example.com --with-numbers -w wordlist.txt

# Harvest email addresses into their own file (username discovery)
cewl http://example.com -e --email_file emails.txt -w wordlist.txt

# Pull document metadata (authors -> usernames)
cewl http://example.com -a --meta_file meta.txt -w wordlist.txt

# Show word frequency to prioritise likely passwords
cewl http://example.com -c -w wordlist_counts.txt

# Route through Burp/another proxy for logging
cewl http://example.com --proxy_host 127.0.0.1 --proxy_port 8080 -w wordlist.txt

# Custom User-Agent to blend in
cewl http://example.com -u "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" -w wordlist.txt

# Chain: CeWL wordlist -> hashcat with rules
cewl http://example.com -m 5 -w cewl.txt
hashcat -m 0 -a 0 hashes.txt cewl.txt -r /usr/share/hashcat/rules/best64.rule

# Chain: CeWL wordlist -> online spray with hydra
cewl http://example.com -w cewl.txt
hydra -L users.txt -P cewl.txt target.com http-post-form "/login:user=^USER^&pass=^PASS^:Invalid"
```

---

## Caveats

- **Authorization required.** Crawling a site you are not authorized to test, and especially using the output to attack accounts, can be illegal. Stay within engagement scope; spidering generates real traffic in the target's web logs.
- **Most useful when users reuse site words** in passwords — pair with mangling rules (hashcat `best64`/`dive`, john rules) since CeWL produces raw words, not mutated candidates.
- **Depth is the runtime knob.** `-d` above 3 on a large site can crawl for a very long time and generate heavy traffic — keep it low and bounded.
- **Output is plain text, one word per line** — deduplicated but not sorted by usefulness unless you use `-c`.
- **`-a` metadata extraction downloads linked documents** (PDF/Office) and relies on a metadata parser being present; it is slower and noisier than plain word harvesting.
- **JavaScript-rendered sites yield little** — CeWL parses returned HTML, not a rendered DOM, so SPA-heavy targets may produce sparse lists.
- **Offsite crawling (`-o`) can wander** beyond the target and out of scope — leave it off unless intentional.
