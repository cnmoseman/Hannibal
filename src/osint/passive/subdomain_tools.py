"""Subdomain / infrastructure enumeration via external CLI tools (passive).

Wraps the keyless passive enumerators that shell out to an installed binary —
theHarvester, subfinder, amass, Sublist3r, dnsrecon, dnstwist — each gated on
the binary being present and bounded by a timeout. All are passive: they query
third-party sources (or, for dnstwist, generate permutations), never the target.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import tempfile

import httpx

from src.osint import audit_exec

from ._common import _IPV4_RE, _doh, _host_of

log = logging.getLogger(__name__)


# A real hostname: dot-separated labels, no spaces. Filters out error strings
# (e.g. "API count exceeded …") that some theHarvester sources leak into hosts.
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_-]{1,63}\.)+[a-z]{2,}$")


def _sync_theharvester_keys(creds: dict) -> None:
    """Write every configured keyed source into theHarvester's api-keys.yaml so
    those sources actually work. The user dir (~/.theHarvester) takes precedence
    over /etc; we seed from the existing config so other stanzas are preserved.
    Stanza/field shapes (key, id+secret, email+key, …) come from the registry."""
    from src.osint.api_services import keys_to_sync
    to_sync = keys_to_sync(creds)
    if not to_sync:
        return
    try:
        import yaml as _yaml
        from pathlib import Path
        cfg_dir = Path.home() / ".theHarvester"
        cfg = cfg_dir / "api-keys.yaml"
        data: dict = {}
        for src in (cfg, Path("/etc/theHarvester/api-keys.yaml")):
            try:
                loaded = _yaml.safe_load(src.read_text())
                if isinstance(loaded, dict):
                    data = loaded
                    break
            except Exception:
                continue
        apikeys = data.get("apikeys")
        if not isinstance(apikeys, dict):
            apikeys = data["apikeys"] = {}
        changed = False
        for stanza_name, vals in to_sync:
            stanza = apikeys.get(stanza_name)
            if not isinstance(stanza, dict):
                stanza = apikeys[stanza_name] = {}
            for field, value in vals.items():
                if stanza.get(field) != value:
                    stanza[field] = value
                    changed = True
        if changed:
            cfg_dir.mkdir(exist_ok=True)
            cfg.write_text(_yaml.safe_dump(data, default_flow_style=False))
    except Exception as exc:
        log.warning("could not sync theHarvester keys: %s", exc)


_TH_SOURCES_CACHE: dict[str, frozenset[str]] = {}


async def _supported_th_sources(binary: str) -> frozenset[str]:
    """Source ids the installed theHarvester actually advertises in its `-h` help.

    Used to filter our `-b` list so an unknown source (names drift between
    versions) can't abort the whole run. Returns an empty set when the probe
    fails or finds nothing — callers treat that as "don't filter". Cached per
    binary path so the probe runs once."""
    if binary in _TH_SOURCES_CACHE:
        return _TH_SOURCES_CACHE[binary]
    from src.osint.api_services import VALID_SOURCE_IDS
    help_text = ""
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-h", timeout=15,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        help_text = (out or b"").decode("utf-8", "replace")
    except Exception:
        pass
    # A source is "supported" if its exact id appears as a token in the help.
    result = frozenset(
        s for s in VALID_SOURCE_IDS if re.search(rf"\b{re.escape(s)}\b", help_text)
    )
    _TH_SOURCES_CACHE[binary] = result
    return result


async def theharvester(target: str, sources: list[str] | None = None) -> dict:
    """Run theHarvester across passive sources for emails/hosts/IPs.

    `sources` is the caller-selected list of theHarvester `-b` source ids; keyed
    sources without configured creds are dropped (see api_services.resolve_sources).
    When None, the default is the keyless base plus every configured keyed source.

    Best-effort: if the binary isn't installed or it times out, returns a status
    note instead of failing the scan. theHarvester is passive (queries public
    sources and search engines — it does not connect to the target)."""
    from src.osint.api_services import resolve_sources
    from src.osint.breach import _load_creds
    domain = _host_of(target)
    binary = shutil.which("theHarvester") or shutil.which("theharvester")
    if not binary:
        return {"installed": False, "emails": [], "hosts": [], "ips": []}

    # Push every configured key into theHarvester's api-keys.yaml, then build the
    # `-b` source list (keyless base + the selected, configured keyed sources).
    creds = _load_creds()
    _sync_theharvester_keys(creds)
    sources_csv = resolve_sources(sources, creds)

    # Drop any source the INSTALLED theHarvester doesn't advertise — an unknown
    # `-b` name makes it abort the whole run ("[!] Invalid source") and write no
    # output. Robust across versions; if the probe fails we leave the list as-is.
    supported = await _supported_th_sources(binary)
    if supported:
        kept = [s for s in sources_csv.split(",") if s in supported]
        if kept:
            sources_csv = ",".join(kept)

    # Run each source as its OWN theHarvester process, concurrently — instead of one
    # batched `-b a,b,c` under a single wall where one slow/broken source (a dead
    # keyless API, a rate-limited engine) starved every other source and the whole
    # run timed out with zero output. Per-source isolation is why discover reliably
    # harvests the emails our batched run dropped. Each source gets its own budget.
    src_list = [s for s in sources_csv.split(",") if s]
    if not src_list:
        return {"installed": True, "emails": [], "hosts": [], "ips": [],
                "sources": "", "error": "no usable theHarvester sources"}
    # theHarvester truncates -f at the first "."; keep the base dot-free (per source).
    safe = re.sub(r"[^a-z0-9]+", "_", domain)
    sem = asyncio.Semaphore(6)          # bound concurrent theHarvester processes

    async def _run_one(source: str) -> dict | None:
        # Unique per-run temp DIR (mkdtemp: atomic, 0700) instead of a predictable
        # pid-based path. Two concurrent same-domain scans used to compute identical
        # bases and read/delete each other's output (data bleed across engagements),
        # and the predictable /tmp name was a symlink-TOCTOU vector. See audit M6.
        tmpdir = tempfile.mkdtemp(prefix=f"th_{safe}_{source}_")
        base = os.path.join(tmpdir, "out")
        async with sem:
            try:
                await audit_exec.run_with_timeout(
                    binary, "-d", domain, "-b", source, "-f", base, timeout=45,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            except Exception:
                return None
        one: dict | None = None
        try:
            with open(base + ".json", encoding="utf-8") as f:
                one = json.load(f)
        except Exception:
            one = None
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        return one

    results = await asyncio.gather(*(_run_one(s) for s in src_list))

    # Merge every source's output; a per-source failure just contributes nothing.
    data: dict = {"emails": [], "hosts": [], "ips": []}
    ok_sources: list[str] = []
    for src, one in zip(src_list, results):
        if not isinstance(one, dict):
            continue
        ok_sources.append(src)
        data["emails"].extend(one.get("emails") or [])
        data["hosts"].extend(one.get("hosts") or [])
        data["ips"].extend(one.get("ips") or [])
    sources_csv = ",".join(ok_sources)

    # Every source failed/timed out → surface it instead of a silent "0 results".
    if not ok_sources:
        return {"installed": True, "sources": ",".join(src_list),
                "error": "theHarvester: all sources failed or timed out",
                "emails": [], "hosts": [], "ips": []}

    emails = sorted({str(e).strip().lower() for e in (data.get("emails") or []) if e})
    hosts: list[dict] = []
    seen: set[str] = set()
    for h in (data.get("hosts") or []):
        s = str(h).strip()
        # Strip a leaked URL-encoded slash prefix (%2F / 2F) that some sources put
        # in front of real subdomains. Matched case-sensitively on the capital F
        # signature so genuine hosts like "2fa.example.com" are left alone.
        s = re.sub(r"^(?:%2[fF]|2F)", "", s)
        if not s:
            continue
        host, _, ip = s.partition(":")
        host = host.strip().lower()
        if host in seen or not _HOSTNAME_RE.match(host):
            continue
        ip = ip.strip()
        seen.add(host)
        hosts.append({"host": host, "ip": ip if _IPV4_RE.match(ip) else ""})
    ips = sorted({str(i).strip() for i in (data.get("ips") or []) if i})
    return {"installed": True, "emails": emails[:200], "hosts": hosts[:500],
            "ips": ips[:200], "total_hosts": len(hosts), "sources": sources_csv}




async def dnstwist_scan(target: str) -> dict:
    """Typosquat / lookalike-domain detection via dnstwist (registered permutations
    only). Passive: it permutes the name and DNS-resolves, never touching the target.
    Lookalikes that have MX are flagged — they can receive mail (phishing-capable)."""
    domain = _host_of(target)
    if not domain or domain.startswith("-"):
        return {"installed": True, "registered": [], "count": 0, "with_mx": 0}
    binary = shutil.which("dnstwist")
    if not binary:
        return {"installed": False, "registered": [], "count": 0, "with_mx": 0}
    # High-signal phishing fuzzers only — excludes the high-volume ones
    # (insertion/subdomain/dictionary/…) so the DNS resolution stays fast.
    fuzzers = "homoglyph,transposition,omission,repetition,hyphenation,bitsquatting,replacement,addition,vowel-swap,tld-swap"
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-r", "-f", "json", "-t", "50", "--fuzzers", fuzzers, "--", domain,
            timeout=90,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except asyncio.TimeoutError:
        return {"installed": True, "error": "dnstwist timed out", "registered": [], "count": 0, "with_mx": 0}
    except Exception as exc:
        return {"installed": True, "error": str(exc)[:120], "registered": [], "count": 0, "with_mx": 0}

    try:
        rows = json.loads(out.decode("utf-8", "replace") or "[]")
    except Exception:
        return {"installed": True, "error": "could not parse dnstwist output", "registered": [], "count": 0, "with_mx": 0}

    registered: list[dict] = []
    for r in rows:
        if not isinstance(r, dict) or r.get("fuzzer") == "*original":
            continue
        dom = str(r.get("domain", "")).strip().lower()
        if not dom or dom == domain:
            continue
        registered.append({
            "domain": dom,
            "fuzzer": str(r.get("fuzzer", "")),
            "ips": [str(x) for x in (r.get("dns_a") or [])][:4],
            "mx": [str(x).rstrip(".") for x in (r.get("dns_mx") or [])][:3],
            "ns": [str(x).rstrip(".") for x in (r.get("dns_ns") or [])][:3],
        })

    # Pull the full DNS picture for each squatting domain — fill any A/NS/MX the
    # dnstwist build didn't resolve (some don't return NS) via DoH. Light: only
    # missing fields, capped, concurrent.
    registered = registered[:200]
    if registered:
        sem = asyncio.Semaphore(10)
        async with httpx.AsyncClient() as client:
            async def _enrich(rec: dict) -> None:
                async with sem:
                    if not rec["ips"]:
                        rec["ips"] = [ip for ip in await _doh(client, rec["domain"], "A") if _IPV4_RE.match(ip)][:4]
                    if not rec["ns"]:
                        rec["ns"] = [x.rstrip(".") for x in await _doh(client, rec["domain"], "NS")][:3]
                    if not rec["mx"]:
                        rec["mx"] = [x.split()[-1].rstrip(".") for x in await _doh(client, rec["domain"], "MX") if x][:3]
            await asyncio.gather(*[_enrich(r) for r in registered])

    registered.sort(key=lambda x: (not x["mx"], x["domain"]))  # mail-capable first
    return {"installed": True, "registered": registered, "count": len(registered),
            "with_mx": sum(1 for r in registered if r["mx"])}


async def subfinder_scan(target: str) -> dict:
    """Passive subdomain enumeration via subfinder, which aggregates ~30+ passive
    sources (many we don't query directly). Best-effort: returns installed:False if
    the binary is missing. `-all` enables every source; subfinder is passive — it
    queries third-party data providers and never connects to the target."""
    domain = _host_of(target)
    binary = shutil.which("subfinder")
    if not binary:
        return {"installed": False, "subdomains": [], "count": 0}
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-d", domain, "-silent", "-all", "-json", timeout=120,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except asyncio.TimeoutError:
        return {"installed": True, "error": "subfinder timed out", "subdomains": [], "count": 0}
    except Exception as exc:
        return {"installed": True, "error": str(exc)[:120], "subdomains": [], "count": 0}

    subs: list[dict] = []
    seen: set[str] = set()
    for line in out.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        host = ""
        if line.startswith("{"):
            try:
                host = str(json.loads(line).get("host", "")).strip().lower()
            except Exception:
                continue
        else:
            host = line.lower()
        # In-scope subdomains only; filter junk that fails the hostname shape.
        if (not host or host in seen or not _HOSTNAME_RE.match(host)
                or not (host == domain or host.endswith("." + domain))):
            continue
        seen.add(host)
        subs.append({"host": host, "ip": ""})
    subs.sort(key=lambda s: s["host"])
    return {"installed": True, "subdomains": subs[:1000], "count": len(subs)}


_AMASS_DB = os.path.expanduser("~/.config/amass/asset.db")
# amass v5 passive enum can hang (known upstream issue) and may fork a background daemon; bound
# the run and kill the whole process group so nothing is left orphaned. Override with
# HANNIBAL_AMASS_TIMEOUT (seconds).
_AMASS_TIMEOUT = max(30.0, float(os.getenv("HANNIBAL_AMASS_TIMEOUT", "180") or 180))


def _kill_process_group(proc) -> None:
    """SIGKILL the child's whole process group (amass may fork a daemon), falling back to the
    single process. Best-effort — never raises."""
    import signal as _signal
    try:
        os.killpg(os.getpgid(proc.pid), _signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


async def amass_scan(target: str) -> dict:
    """Passive subdomain enumeration via amass v5.

    amass v5 stores results in a SQLite DB (~/.config/amass/asset.db) instead
    of printing to stdout (breaking change from v3/v4). We run the enum, then
    query the DB for FQDNs matching the target domain."""
    domain = _host_of(target)
    # Kali's /usr/bin/amass is a wrapper that runs `sudo libpostal_data download`
    # on first invocation — hangs without a tty. Use the real binary directly.
    binary = None
    for p in ("/usr/lib/amass/amass", shutil.which("amass")):
        if p and os.path.isfile(p):
            binary = p
            break
    if not binary:
        return {"installed": False, "subdomains": [], "count": 0}

    proc = None
    timed_out = False
    try:
        proc = await audit_exec.create_subprocess_exec(
            binary, "enum", "-passive", "-d", domain,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,   # own process group → we can kill amass AND any daemon it forks
        )
        try:
            await asyncio.wait_for(proc.wait(), timeout=_AMASS_TIMEOUT)
        except asyncio.TimeoutError:
            # amass hung; whatever it found so far is already persisted in the asset DB, so we
            # kill it (below) and still read the partial results rather than returning nothing.
            timed_out = True
            log.warning("amass passive enum for %s exceeded %.0fs — killing its process group",
                        domain, _AMASS_TIMEOUT)
    except Exception as exc:
        return {"installed": True, "error": str(exc)[:120], "subdomains": [], "count": 0}
    finally:
        if proc and proc.returncode is None:
            _kill_process_group(proc)
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)   # reap so it's not a zombie
            except Exception:
                pass

    subs = await asyncio.to_thread(_read_amass_db, domain)
    return {"installed": True, "subdomains": subs[:2000], "count": len(subs), "timed_out": timed_out}


def _read_amass_db(domain: str) -> list[dict]:
    """Read subdomains for *domain* from the amass v5 SQLite asset DB."""
    import sqlite3
    db_path = _AMASS_DB
    if not os.path.isfile(db_path):
        return []
    try:
        conn = sqlite3.connect(db_path, timeout=5)
        rows = conn.execute(
            "SELECT DISTINCT fqdn FROM fqdn WHERE fqdn LIKE ? OR fqdn = ?",
            (f"%.{domain}", domain),
        ).fetchall()
        conn.close()
    except Exception:
        return []
    seen: set[str] = set()
    subs: list[dict] = []
    for (host_raw,) in rows:
        host = host_raw.strip().lower()
        if not host or host in seen or not _HOSTNAME_RE.match(host):
            continue
        seen.add(host)
        subs.append({"host": host, "ip": ""})
    subs.sort(key=lambda s: s["host"])
    return subs


async def sublist3r_scan(target: str) -> dict:
    """Passive subdomain enumeration via sublist3r. Queries Google, Yahoo, Bing,
    Baidu, Virustotal, DNSdumpster, and others — catches subs that subfinder and
    theHarvester miss. Returns installed:False if the binary is missing."""
    domain = _host_of(target)
    binary = shutil.which("sublist3r")
    if not binary:
        return {"installed": False, "subdomains": [], "count": 0}
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-d", domain, "-n", timeout=180,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except asyncio.TimeoutError:
        return {"installed": True, "error": "sublist3r timed out", "subdomains": [], "count": 0}
    except Exception as exc:
        return {"installed": True, "error": str(exc)[:120], "subdomains": [], "count": 0}

    subs: list[dict] = []
    seen: set[str] = set()
    for line in out.decode("utf-8", "replace").splitlines():
        host = line.strip().lower()
        if (not host or host in seen or not _HOSTNAME_RE.match(host)
                or not (host == domain or host.endswith("." + domain))):
            continue
        seen.add(host)
        subs.append({"host": host, "ip": ""})
    subs.sort(key=lambda s: s["host"])
    return {"installed": True, "subdomains": subs[:2000], "count": len(subs)}


async def dnsrecon_scan(target: str) -> dict:
    """Standard DNS enumeration via dnsrecon -t std. Finds hosts from SOA, NS, MX,
    SRV, and TXT records that pure subdomain tools miss (e.g. _sip._tcp, _xmpp,
    _kerberos SRV targets)."""
    domain = _host_of(target)
    binary = shutil.which("dnsrecon")
    if not binary:
        return {"installed": False, "subdomains": [], "count": 0}
    try:
        out = await audit_exec.run_with_timeout(
            binary, "-d", domain, "-t", "std", "-j", "/dev/stdout", timeout=120,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
    except asyncio.TimeoutError:
        return {"installed": True, "error": "dnsrecon timed out", "subdomains": [], "count": 0}
    except Exception as exc:
        return {"installed": True, "error": str(exc)[:120], "subdomains": [], "count": 0}

    subs: list[dict] = []
    seen: set[str] = set()
    raw = out.decode("utf-8", "replace").strip()
    try:
        records = json.loads(raw) if raw.startswith("[") else []
    except Exception:
        records = []
    for rec in records:
        for key in ("name", "target", "mname", "exchange"):
            host = str(rec.get(key, "")).strip().rstrip(".").lower()
            if (not host or host in seen or not _HOSTNAME_RE.match(host)
                    or not (host == domain or host.endswith("." + domain))):
                continue
            ip = str(rec.get("address", "")).strip()
            seen.add(host)
            subs.append({"host": host, "ip": ip if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) else ""})
    subs.sort(key=lambda s: s["host"])
    return {"installed": True, "subdomains": subs[:2000], "count": len(subs)}


