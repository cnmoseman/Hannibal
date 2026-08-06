"""Per-host on-demand scan commands for the Active tab.

The Scan expand-panel offers the operator a small set of ready-to-run command STRINGS for a
single host — five generic scans (nuclei / ffuf / feroxbuster / nikto / nmap) plus one
tech-based bonus (e.g. WordPress -> wpscan). This module builds those deterministic templates
from the host's own probed data so they open pre-filled, and exposes the compact host context
the AI "Regenerate" pass consumes to tailor them further (see regenerate.py).

Templates deliberately OMIT the browser User-Agent flag: the executor auto-injects a rotating
UA into bare nuclei/ffuf/feroxbuster/nikto/nmap commands, so leaving it out keeps the displayed
command clean while the real run is still un-fingerprinted. Execution goes through the existing
POST /api/commands/run path — scope gate, sudo gate, and streaming all come for free.
"""
from __future__ import annotations

import shutil

from src.osint.active import _NUCLEI_TAGS, tech_to_nuclei_tags
from src.osint.active_funnel.stages import _web_targets
from src.osint.wordlists import select_wordlist

# Ordered tech -> (tool, command-template) map for the bonus "tech-based" slot. First keyword
# that appears in the host's technologies/server wins. {url}/{host} are substituted; the mapped
# tool is only offered when its binary is installed, otherwise it falls back to a nuclei tag run.
# Kept as a list (not dict) so match order is deterministic and the most-specific stacks lead.
TECH_TOOL: list[tuple[str, str, str]] = [
    ("wordpress", "wpscan", "wpscan --url {url} --enumerate vp,vt,u --random-user-agent"),
    ("drupal", "droopescan", "droopescan scan drupal -u {url}"),
    ("joomla", "droopescan", "droopescan scan joomla -u {url}"),
    ("silverstripe", "droopescan", "droopescan scan silverstripe -u {url}"),
    ("moodle", "moodlescan", "moodlescan -u {url}"),
    ("magento", "nuclei", "nuclei -u {url} -tags magento -timeout 8 -rate-limit 60"),
    ("jenkins", "nuclei", "nuclei -u {url} -tags jenkins -timeout 8 -rate-limit 60"),
    ("tomcat", "nuclei", "nuclei -u {url} -tags tomcat -timeout 8 -rate-limit 60"),
    ("confluence", "nuclei", "nuclei -u {url} -tags confluence,atlassian -timeout 8 -rate-limit 60"),
    ("gitlab", "nuclei", "nuclei -u {url} -tags gitlab -timeout 8 -rate-limit 60"),
]

# Documented fallback so an ffuf/ferox template always carries a real-looking -w even when no
# wordlist is detected on the host (the operator edits it; the linter flags a truly missing path).
_WORDLIST_FALLBACK = "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt"


def _primary_target(node) -> tuple[str, int, str]:
    """(scheme, port, url) for the host's primary responding web port — the URL the generic
    web scans target. Falls back to the node's scheme when no port list was captured."""
    targets = _web_targets(node)
    return targets[0] if targets else ("https", 443, f"https://{node.value}")


def _nuclei_tags(technologies, server: str) -> str:
    """Baseline high-signal tags + any tech-specific tags, de-duped, order-preserving."""
    tags = list(_NUCLEI_TAGS.split(","))
    for t in tech_to_nuclei_tags(technologies, server):
        if t not in tags:
            tags.append(t)
    return ",".join(tags)


def _tech_command(url: str, technologies, server: str) -> dict | None:
    """The one tech-based bonus command, or None when nothing matches. Prefers the mapped
    standalone tool when it's installed; otherwise falls back to a nuclei tag run so the row
    still does something useful."""
    hay = " ".join(str(t) for t in (technologies or [])).lower() + " " + (server or "").lower()
    for keyword, tool, template in TECH_TOOL:
        if keyword not in hay:
            continue
        if tool == "nuclei" or shutil.which(tool):
            return {"id": "tech", "tool": tool, "command": template.format(url=url),
                    "note": f"{keyword.title()} detected"}
        # Mapped tool not installed — degrade to a tech-tagged nuclei run rather than drop it.
        tags = _nuclei_tags(technologies, server)
        return {"id": "tech", "tool": "nuclei",
                "command": f"nuclei -u {url} -tags {tags} -timeout 8 -rate-limit 60",
                "note": f"{keyword.title()} detected — {tool} not installed, using nuclei"}
    return None


def build_commands(node) -> list[dict]:
    """The deterministic generic + tech-based scan commands for one host, as
    [{id, tool, command, note?}] — pre-filled from the host's probed data."""
    scheme, port, url = _primary_target(node)
    host = node.value
    technologies = node.data.get("technologies") or []
    server = node.data.get("server") or ""
    wordlist = select_wordlist(technologies) or _WORDLIST_FALLBACK
    tags = _nuclei_tags(technologies, server)
    ssl = " -ssl" if scheme == "https" else ""

    commands: list[dict] = [
        {"id": "nuclei", "tool": "nuclei",
         "command": f"nuclei -u {url} -tags {tags} -timeout 8 -retries 1 -c 5 -rl 25 -silent -nc -duc",
         "note": "Template-based vuln & exposure checks, tech-targeted"},
        {"id": "ffuf", "tool": "ffuf",
         "command": (f"ffuf -u {url}/FUZZ -w {wordlist} "
                     "-mc 200,204,301,302,307,401,403 -t 8 -rate 20"),
         "note": "Fast flat content discovery"},
        {"id": "feroxbuster", "tool": "feroxbuster",
         "command": (f"feroxbuster -u {url} -w {wordlist} -d 2 --time-limit 5m --rate-limit 10 "
                     "--timeout 15 -s 200,204,301,302,307,401,403,500 --auto-bail --thorough"),
         "note": "Recursive deep content discovery"},
        {"id": "nikto", "tool": "nikto",
         "command": f"nikto -h {host} -port {port}{ssl} -nointeractive -no404 -maxtime 15m",
         "note": "Web-server misconfig / dangerous files / outdated software"},
        {"id": "nmap", "tool": "nmap",
         "command": f"nmap -Pn -n -sV -T4 --top-ports 200 {host}",
         "note": "Service/version detection on the top 200 ports"},
    ]
    tech = _tech_command(url, technologies, server)
    if tech:
        commands.append(tech)
    return commands


def node_context(node) -> dict:
    """Compact host fingerprint the AI Regenerate pass reasons over — only the signals that
    should shape a tailored command (never raw blobs)."""
    scheme, port, url = _primary_target(node)
    shodan = node.data.get("shodan") or {}
    open_ports = []
    for p in (node.data.get("open_ports") or []):
        if isinstance(p, dict):
            open_ports.append({k: p.get(k) for k in ("port", "service", "version") if p.get(k)})
    return {
        "host": node.value,
        "ip": node.data.get("ip"),
        "url": url,
        "scheme": scheme,
        "port": port,
        "title": node.data.get("title"),
        "server": node.data.get("server"),
        "http_status": node.data.get("http_status"),
        "technologies": node.data.get("technologies") or [],
        "open_ports": open_ports,
        "shodan_cves": (shodan.get("vulns") or [])[:20],
    }
