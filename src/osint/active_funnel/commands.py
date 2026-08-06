"""Per-stage 'exactly what runs' for the Active-tab Codex.

The Codex modal must tell the operator the EXACT command/tool each funnel stage fires — and how
it changes with the stealth profile (most visibly the liveness pre-filter, which goes passive on
stealthy profiles and active-nmap on loud ones). To keep that honest, the strings are ASSEMBLED
FROM THE REAL FLAG CONSTANTS the runners use (probe._LIVENESS_FLAGS/_ENRICH_FLAGS,
active_probe._WEB_ALIVE_PORTS/_NMAP_TIMING, governor.to_tool_flags/visual_threads) rather than
retyped — so the Codex can't drift from what the code actually executes.
"""
from __future__ import annotations

from src.osint.active_funnel.governor import (
    STEALTHY_PROFILES, get_profile, to_tool_flags, visual_threads,
)


def _httpx(profile, base_flags) -> str:
    """`httpx-toolkit` with the stage's base flags + the profile's rate/concurrency pacing —
    exactly what the batched pass runs (minus the per-run egress proxy, which varies)."""
    flags = list(base_flags) + to_tool_flags(profile, "httpx-toolkit")
    return "httpx-toolkit " + " ".join(flags)


def stage_commands(profile_name: str) -> list[dict]:
    """The ordered tool invocations for every funnel stage under `profile_name`, as
    [{stage, label, lines: [str, ...], passive: bool}]. `passive` marks a stage that sends the
    target no packets (Seed/Select, and the InternetDB pre-filter line)."""
    from src.osint.active_funnel.probe import (
        _ENRICH_FLAGS, _LIVENESS_FLAGS, _LIVENESS_REQ_TIMEOUT, liveness_ports,
    )
    from src.osint.active_probe import _NMAP_TIMING, _WEB_ALIVE_PORTS

    profile = get_profile(profile_name)
    stealthy = profile.name in STEALTHY_PROFILES
    webports = ",".join(str(p) for p in _WEB_ALIVE_PORTS)
    timing = _NMAP_TIMING.get(profile.name, "-T4")
    threads = visual_threads(profile)
    lports = liveness_ports(profile)                   # scheme-pinned liveness web-port set (wide/narrow)
    n_lports = lports.count(",") + 1

    # Liveness pre-filter — the profile-gated step. Stealthy: passive Shodan InternetDB (no nmap
    # fan-out to trip an IDS). Loud: a fast connect scan on the web ports.
    if stealthy:
        prefilter = ("① InternetDB lookup per IP  (passive · keyless · zero packets to target) "
                     "— skip only hosts Shodan knows have no web port; unknown/no-record hosts "
                     "are still probed")
    else:
        prefilter = (f"① nmap -sT -Pn -n {timing} --open -p {webports} -iL <live IPs>  "
                     "(fast active dead-skip)")

    return [
        {"stage": "seed", "label": "Seed", "passive": True, "lines": [
            "no target contact — pulls hosts + resolved IPs from the passive scan into the funnel"]},
        {"stage": "resolve", "label": "Resolve", "passive": False, "lines": [
            "internal DNS lookup via Python's socket.getaddrinfo(host) — NOT a shell command; "
            "runs in-process against your system resolver (IP-literal nodes pass straight through)"]},
        {"stage": "liveness", "label": "Liveness", "passive": False, "lines": [
            prefilter,
            "② " + _httpx(profile, _LIVENESS_FLAGS) + f" -ports {lports}",
            f"   (probes {n_lports} scheme-pinned web port(s) per host — every responder kept as a sub-row)",
            f"③ curl_cffi browser-TLS GET (https→http, {_LIVENESS_REQ_TIMEOUT}s) on non-responders "
            "— rescues JA3/JA4-WAF hosts the Go probe couldn't reach"]},
        {"stage": "visual", "label": "Visual", "passive": False, "lines": [
            f"gowitness scan file -f <alive web hosts> --threads {threads}  (enrich only)"]},
        {"stage": "fingerprint", "label": "Fingerprint", "passive": False, "lines": [
            _httpx(profile, _ENRICH_FLAGS) + "  (batched enrichment: TLS/tech/favicon/JARM)",
            "per-host GET + TLS handshake for hosts the batch missed; EASM score assigned",
            "Team Cymru ASN lookup per IP  (passive · owner + on-prem/cloud tag)"]},
        {"stage": "select", "label": "Select", "passive": True, "lines": [
            "no target contact — hand-pick the hosts worth a closer look (the funnel's last step)",
            "loud scanning is then per-host in the Scan panel: nuclei / ffuf / feroxbuster / "
            "nikto / nmap (+ wpscan), each editable, AI-tailorable, and run on demand"]},
    ]
