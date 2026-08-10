"""Seed a fuller demo dataset into the Command Post over real mTLS.

Run inside the command-post container (has core/, operator_agent/, httpx, and the
/certs volume):  docker compose exec -T command-post python - < scripts/seed_more.py

Pushes a realistic eng-1 finding set from BOTH operators. Several findings are
reported by alice AND bob (same deterministic fingerprint) so they collapse to one
aggregate row with reported_by unioned; the rest are operator-unique. Idempotent:
fixed last_seen means re-running replays to the same keys (no double count).
"""
from operator_agent.client import PushClient
from core.fingerprint import Finding, compute_fingerprint

ENG = "eng-1"
LAST_SEEN = "2026-08-10T18:00:00+00:00"  # recent + fixed -> deterministic, not clamped

# (source, asset, severity, title, identity_parts, who)  who in {"alice","bob","both"}
SPECS = [
    ("nmap",   "10.13.37.5",  "critical", "OpenSSH 7.2p1 — CVE-2016-0777 info leak", ("tcp","22","ssh"),        "both"),
    ("nuclei", "10.13.37.9",  "high",     "Exposed .git directory over HTTP",        ("tcp","80","http","git"), "both"),
    ("nuclei", "10.13.37.9",  "medium",   "Directory listing enabled",               ("tcp","80","http","dir"), "both"),
    ("nuclei", "10.13.37.9",  "medium",   "CORS misconfiguration (wildcard origin)", ("tcp","80","http","cors"),"both"),
    ("nuclei", "10.13.37.11", "critical", "Log4Shell RCE — CVE-2021-44228",          ("tcp","8080","log4j"),    "alice"),
    ("nuclei", "10.13.37.12", "high",     "Unauthenticated Jenkins console",         ("tcp","8080","jenkins"),  "alice"),
    ("nmap",   "10.13.37.5",  "low",      "Weak TLS ciphers (3DES/CBC)",             ("tcp","443","ciphers"),   "alice"),
    ("nmap",   "10.13.37.40", "high",     "Redis reachable with no auth",            ("tcp","6379","redis"),    "alice"),
    ("nmap",   "10.13.37.20", "medium",   "SMBv1 enabled (EternalBlue exposure)",    ("tcp","445","smb"),       "bob"),
    ("nuclei", "10.13.37.30", "critical", "SQL injection in /login",                 ("tcp","443","sqli"),      "bob"),
    ("nuclei", "10.13.37.25", "low",      "Server version disclosure in headers",    ("tcp","443","banner"),    "bob"),
    ("nuclei", "10.13.37.30", "info",     "robots.txt exposes admin paths",          ("tcp","443","robots"),    "bob"),
]


def _finding(op, source, asset, severity, title, ident):
    return Finding(
        engagement_id=ENG, fingerprint=compute_fingerprint(ENG, source, *ident),
        source=source, severity=severity, title=title, asset=asset,
        operator_id=op, last_seen=LAST_SEEN, data={"proto": ident[0], "port": ident[1]},
    )


def batch_for(op):
    out = []
    for source, asset, sev, title, ident, who in SPECS:
        if who == op or who == "both":
            out.append(_finding(op, source, asset, sev, title, ident))
    return out


def push_as(op):
    client = PushClient(
        "https://nginx:8443",
        client_cert=f"/certs/{op}.crt", client_key=f"/certs/{op}.key",
        ca_cert="/certs/root_ca.crt", verify="/certs/root_ca.crt",
    )
    try:
        res = client.push(op, ENG, batch_for(op))
        print(f"[{op}] HTTP {res.status_code} count={res.count} delta={res.delta}")
    finally:
        client.close()


for op in ("alice", "bob"):
    push_as(op)
print("seed complete")
