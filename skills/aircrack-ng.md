---
name: aircrack-ng
description: Use this skill whenever a task involves cracking Wi-Fi passwords, recovering a WPA/WPA2 PSK from a captured handshake, breaking WEP keys, running an offline dictionary or brute-force attack against a .cap/.pcap wireless capture, converting a handshake for GPU cracking, or any use of aircrack-ng. Trigger on phrases like "crack the Wi-Fi password", "crack the WPA handshake", "recover the WPA2 key", "break WEP", "dictionary attack the handshake", "crack this .cap file", or any mention of aircrack-ng directly — even if the user doesn't name it but the task is offline wireless key recovery from a capture.
---

# Aircrack-ng

## What It Is

Aircrack-ng is the offline key-recovery tool of the aircrack-ng suite. It cracks WEP keys statistically (from captured IVs) and WPA/WPA2-PSK keys by dictionary/brute-force against a captured 4-way handshake or PMKID. It does not capture traffic itself — it consumes `.cap`/`.pcap` files produced by airodump-ng.

**Check installed:** `aircrack-ng --help | head -1` (or `which aircrack-ng`)
**No special privileges to crack** — cracking a capture file is pure CPU work and needs no root and no wireless adapter. Root/monitor mode is only needed for the *capture* stage (airodump-ng/aireplay-ng), not here.

---

## How It Works

1. **Read the capture** — parses the `.cap`/`.pcap` for the target BSSID's handshake (WPA) or collected IVs (WEP).
2. **Detect attack type** — auto-selects WEP or WPA based on what's in the file; force with `-a 1` (WEP) or `-a 2` (WPA).
3. **WPA**: for each candidate passphrase in the wordlist, derives the PMK/PTK and checks it against the captured handshake MICs. Purely offline — no traffic.
4. **WEP**: applies the PTW (default) or KoreK statistical attacks against accumulated IVs to recover the key.
5. **Result** — prints `KEY FOUND! [ key ]` on success, or exhausts the wordlist/IVs and reports failure.

**Default behavior** (`aircrack-ng capture.cap`): auto-detects WEP vs WPA. If multiple networks are present it lists them and prompts you to pick one — filter non-interactively with `-b <bssid>`. WPA cracking **requires** `-w <wordlist>`; without one it cannot proceed.

---

## Agent Integration — Hannibal

- **Invoke:** subprocess shell — `aircrack-ng [options] <capture.cap>`
- **Privileges:** none. Cracking is offline CPU work; no root, no Wi-Fi adapter needed.
- **Non-interactive:** always pass `-b <bssid>` when the capture holds more than one AP, otherwise aircrack-ng prints a menu and waits for keyboard input (agent hang). For WPA always pass `-w`.
- **Timeouts:** depends entirely on wordlist size and CPU. rockyou (~14M) on a CPU is minutes–hours. WEP with enough IVs is seconds–minutes. Set a hard timeout and prefer GPU conversion (`-j`) for large keyspaces.
- **Exit codes:** `0` when a key is found; non-zero when not found or on error. **Always also grep stdout for `KEY FOUND!`** — that string is the reliable success signal.
- **Nothing-found vs failure:** wordlist exhausted with no match = passphrase not in list (not a tool failure — try a bigger/targeted wordlist or rules). "No valid WPA handshakes found" / "Unsupported file format" = the capture is bad — recapture with airodump-ng. WEP "Failed. Next try with N IVs" = need more IVs.
- **Cleanup:** none. Reads input files, writes only the optional `-l` keyfile.
- **Chain output to:** the recovered PSK feeds Wi-Fi association / further internal recon; convert handshakes with `-j` for hashcat (mode 22000/2500) or `-J` for older tools; build/feed wordlists from crunch, john, or hashcat rules via stdin (`-w -`).

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Crack WPA/WPA2 handshake with a wordlist | `aircrack-ng -w <wordlist> -b <bssid> capture.cap` |
| Multiple wordlists in one run | `aircrack-ng -w list1.txt,list2.txt capture.cap` |
| Pipe candidates from another tool | `crunch ... | aircrack-ng -w - -b <bssid> capture.cap` |
| Crack WEP from collected IVs | `aircrack-ng capture.cap` (or `-a 1`) |
| Force WPA mode | `aircrack-ng -a 2 -w <wordlist> capture.cap` |
| Save the found key to a file | add `-l found.txt` |
| Filter to one AP by name | `-e <essid>` |
| Convert handshake for hashcat (hccapx) | `aircrack-ng -j out capture.cap` |
| Convert handshake for old GPU tools (hccap) | `aircrack-ng -J out capture.cap` |
| Benchmark WPA crack speed | `aircrack-ng -S` |
| Use a precomputed PMK database | `aircrack-ng -r <airolib-db> -e <essid> capture.cap` |

---

## Core Options

| Flag | Description |
|------|-------------|
| `-w <files>` | Wordlist(s) for WPA, comma-separated. `-w -` reads candidates from stdin. **Required for WPA.** |
| `-b <bssid>` | Target AP MAC — selects one network non-interactively from a multi-AP capture |
| `-e <essid>` | Target network name (ESSID) filter |
| `-a <1\|2>` | Force attack mode: `1` = WEP, `2` = WPA |
| `-l <file>` | Write the recovered key to a file (lowercase L) |
| `-p <n>` | Number of CPU threads to use |
| `-q` | Quiet — suppress the live status display |
| `-S` | WPA cracking speed benchmark |

---

## WPA / WPA2 Specifics

| Flag | Description |
|------|-------------|
| `-w <wordlist>` | Dictionary — the only attack against WPA-PSK. No wordlist, no crack. |
| `-r <database>` | Use an airolib-ng PMK database (precomputed, ESSID-specific) for speed |
| `-E <file>` | Export to an EWSA project file |
| `-j <file>` | Write a hashcat `.hccapx` capture (GPU cracking, hashcat WPA modes) |
| `-J <file>` | Write an older `.hccap` capture |

> WPA/WPA2-PSK has no statistical shortcut: every guess requires a PMK derivation. Strong/random passphrases are effectively uncrackable by dictionary. Use targeted wordlists, rules, or GPU (hashcat) for large keyspaces.

---

## WEP Specifics

| Flag | Description |
|------|-------------|
| (default) | PTW attack — fastest; needs ARP-request packets in the capture |
| `-K` | Use the KoreK attacks instead of PTW |
| `-n <bits>` | WEP key length: 64, 128, 152, 256, 512 |
| `-c` | Restrict search to alphanumeric key bytes |
| `-t` | Restrict to binary-coded-decimal key bytes |
| `-h` | Restrict to numeric key bytes (Fritz!BOX) |
| `-d <mask>` | Known key bytes mask |
| `-f <n>` | KoreK fudge factor — raise to try harder (slower) |
| `-s` | Show the ASCII version of the recovered key |

> WEP is statistically broken. PTW typically needs ~20,000–40,000 data IVs for 64-bit and ~40,000–85,000+ for 128-bit. Generate IVs fast with `aireplay-ng -3` (ARP replay) while airodump-ng captures.

---

## Common Commands

```bash
# Standard WPA2 crack with rockyou, targeting one AP
aircrack-ng -w /usr/share/wordlists/rockyou.txt -b AA:BB:CC:DD:EE:FF capture-01.cap

# Multiple wordlists, save the key out
aircrack-ng -w rockyou.txt,custom.txt -b AA:BB:CC:DD:EE:FF -l found.txt capture-01.cap

# Pipe generated candidates (mask/brute) straight in — no temp file
crunch 8 8 0123456789 | aircrack-ng -w - -b AA:BB:CC:DD:EE:FF capture-01.cap

# Filter by network name instead of BSSID
aircrack-ng -w rockyou.txt -e CorpWiFi capture-01.cap

# Convert a captured handshake for GPU cracking with hashcat
aircrack-ng -j corp_handshake capture-01.cap     # -> corp_handshake.hccapx
# then: hashcat -m 22000 corp_handshake.hccapx rockyou.txt   (or -m 2500 for .hccap)

# Crack WEP from collected IVs (auto-detects; PTW by default)
aircrack-ng capture-01.cap

# Force WEP 128-bit, show ASCII key
aircrack-ng -a 1 -n 128 -s capture-01.cap

# Use a precomputed PMK database (airolib-ng) for fast WPA checks
aircrack-ng -r pmk.db -e CorpWiFi capture-01.cap

# Benchmark how fast this host cracks WPA
aircrack-ng -S
```

---

## Caveats

- **Authorization is mandatory.** Only crack captures from networks you own or have written permission to test. Capturing/cracking others' Wi-Fi is illegal in most jurisdictions.
- **You need a valid capture first.** WPA cracking requires a complete 4-way handshake (or PMKID) in the `.cap`; WEP needs enough IVs. Capture with airodump-ng; force handshakes with `aireplay-ng -0` deauth.
- **WPA is dictionary-only.** There is no statistical attack against WPA-PSK — success depends entirely on the wordlist. Random passphrases won't fall.
- **Always pin the target** with `-b`/`-e` in multi-AP captures or aircrack-ng prompts interactively and the agent hangs.
- **Confirm success on `KEY FOUND!`**, not just exit code, when scripting.
- **GPU is far faster** for big keyspaces — convert with `-j` and run hashcat (mode 22000 for hccapx) rather than CPU-cracking huge lists.
- **WEP byte-restriction flags** (`-c`/`-t`/`-h`) only help if you know the key charset; otherwise they cause misses.
