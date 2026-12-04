"""Per-asset triage rows for the Command Post asset grid.

The lead's asset view collapses every pushed finding into ONE row per asset carrying:
the worst severity on it, how many findings it has, the union of technology tags and
CVE ids seen on it, whether any of those CVEs is known-exploited (KEV), a priority
score, and which operators are already assigned to it. The grid filters on the tech
tags (search "wordpress" -> every WordPress asset) and multi-selects rows to bulk-assign.

Pure and stdlib-only, so it is unit-testable without a DB or the app and stays in
lockstep with the coverage/deconfliction logic that reads the same finding shape.
"""

from __future__ import annotations

from typing import Any, Iterable

# Worst-severity -> base priority. Mirrors the metrics severity bands; the grid sorts
# on the composite score below, not raw severity, so a much-hit high can outrank a
# lone critical when the lead wants blast radius.
_SEV_SCORE = {"critical": 100, "high": 70, "medium": 40, "low": 15, "info": 5}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


def _sev(v: Any) -> str:
    s = (str(v or "")).strip().lower()
    return s if s in _SEV_RANK else "unknown"


def _worst(sevs: Iterable[str]) -> str:
    return min((s for s in sevs), key=lambda s: _SEV_RANK.get(s, 5), default="unknown")


def _tech_of(data: Any) -> list[str]:
    """Normalized tech tags from a finding's data blob. Accepts data['tech'] as a list
    or a single string; lower-cased, blanks dropped. Non-dict data contributes none."""
    if not isinstance(data, dict):
        return []
    raw = data.get("tech") or data.get("technologies") or []
    if isinstance(raw, str):
        raw = [raw]
    out = []
    for t in raw:
        t = (str(t or "")).strip().lower()
        if t:
            out.append(t)
    return out


def _cves_of(data: Any) -> list[str]:
    if not isinstance(data, dict):
        return []
    ids = data.get("cve_ids") or []
    if isinstance(ids, str):
        ids = [ids]
    return [str(c).strip().upper() for c in ids if c]


def _host_of(tok: str) -> str:
    """Bare host from a raw target token: scheme / userinfo / port / path stripped, lower-cased.
    An IPv6 literal (bracketed or bare) is preserved whole. '' for a blank token."""
    t = (str(tok or "")).strip().lower()
    if not t:
        return ""
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0]              # drop any /path
    t = t.rsplit("@", 1)[-1]            # drop any userinfo@
    if t.startswith("["):              # [ipv6]:port
        return t[1:].split("]", 1)[0]
    if t.count(":") >= 2:              # bare IPv6 literal — colons are not a port separator
        return t
    return t.split(":", 1)[0]          # hostname[:port] or ipv4[:port]


def _cmd_identities(c: dict) -> set[str]:
    """Every token a command can be matched to an asset by: the host it named, the IP it resolved
    to, and the host parsed from its raw `target` (covers older rows that predate resolution, and
    multi-target commands). All lower-cased, blanks dropped."""
    ids: set[str] = set()
    for k in ("target_host", "target_ip"):
        v = (str(c.get(k) or "")).strip().lower()
        if v:
            ids.add(v)
    for piece in (str(c.get("target") or "")).split(","):
        h = _host_of(piece)
        if h:
            ids.add(h)
    ids.discard("")
    return ids


def _cmd_canonical(c: dict) -> str:
    """The identity a command-only asset card is keyed by: prefer the resolved IP (so a hostname-
    and an IP-targeted command collapse onto one card), else the named host, else the raw target's
    host. '' when the command named no target."""
    ip = (str(c.get("target_ip") or "")).strip().lower()
    if ip:
        return ip
    host = (str(c.get("target_host") or "")).strip().lower()
    if host:
        return host
    for piece in (str(c.get("target") or "")).split(","):
        h = _host_of(piece)
        if h:
            return h
    return ""


def _asset_identities(asset: str, host: dict | None) -> set[str]:
    """The tokens that identify one asset: its key plus the IP / PTR / hostname the funnel enriched
    it with — so a command run against the IP matches an asset keyed by hostname, and vice-versa."""
    ids = {(asset or "").strip().lower()}
    if isinstance(host, dict):
        for k in ("ip", "ptr", "hostname"):
            v = (str(host.get(k) or "")).strip().lower()
            if v:
                ids.add(v)
    ids.discard("")
    return ids


def _shape_commands(cmds: Iterable[dict]) -> list[dict]:
    """Command-log rows shaped for the asset modal's Scan Output, oldest first."""
    out = [{
        "ts": c.get("ts") or "",
        "agent_name": c.get("agent_name") or "",
        "command": c.get("command") or "",
        "target": c.get("target") or "",
        "target_host": c.get("target_host") or "",
        "target_ip": c.get("target_ip") or "",
        "target_url": c.get("target_url") or "",
        "exit_code": c.get("exit_code"),
        "blocked": bool(c.get("blocked")),
        # Output only when the store was asked for it (the asset detail); the grid's rows never
        # carry the key, so they stay as before.
        **({"output": c.get("output") or "", "output_full_len": c.get("output_full_len") or 0}
           if "output" in c else {}),
    } for c in cmds]
    out.sort(key=lambda c: c["ts"])
    return out


def _priority(worst: str, count: int, kev: bool) -> int:
    """Composite priority: severity base + a capped volume bonus + a KEV surcharge.
    Deterministic and explainable — a lead can see why a row ranks where it does."""
    base = _SEV_SCORE.get(worst, 5)
    volume = min(max(count - 1, 0), 10) * 2      # up to +20 for blast radius
    return base + volume + (25 if kev else 0)    # KEV = actively exploited -> top


def asset_grid(findings: Iterable[dict], assignments: Iterable[dict] | None = None,
               commands: Iterable[dict] | None = None) -> list[dict]:
    """One triage row per named asset, most-urgent first.

    Each row: {asset, tech[], cves[], kev, worst, count, priority, operators[]}.
    `findings`: dicts with `severity`, `asset`, and `data` ({tech[], cve_ids[], kev}).
    `assignments`: dicts with `operator_id`, `target_type` (host/ip/asset/cve),
    `target_value`; used to badge who is already on each asset (name match for
    host/ip/asset, CVE match for cve). Assignments never gate — annotation only.
    The unattributed bucket is dropped: it is not a real, assignable target.

    `commands`: the engagement's pushed command log (operator-run commands). When given, every
    row also carries a `command_count` (how many logged commands hit that asset, matched by the
    host/IP/URL the command resolved to), and a synthetic `command_only: True` row is added for any
    command target that no finding-asset covers — so a host you only ever ran an ad-hoc command
    against still gets a card. When omitted, the output is exactly the finding-only grid (no extra
    keys, no synthetic rows), so existing callers are unaffected."""
    sevs: dict[str, list[str]] = {}
    tech: dict[str, set[str]] = {}
    cves: dict[str, set[str]] = {}
    kev: dict[str, bool] = {}
    by_asset: dict[str, list[dict]] = {}
    for f in findings:
        asset = (f.get("asset") or "").strip()
        if not asset:
            continue
        sevs.setdefault(asset, []).append(_sev(f.get("severity")))
        by_asset.setdefault(asset, []).append(f)
        data = f.get("data")
        for t in _tech_of(data):
            tech.setdefault(asset, set()).add(t)
        for c in _cves_of(data):
            cves.setdefault(asset, set()).add(c)
        if isinstance(data, dict) and data.get("kev"):
            kev[asset] = True

    # Who is on each asset (badging): host/ip/asset by normalized name, cve by the
    # asset's CVE set. Same rule the metrics coverage annotation uses.
    norm: dict[str, list[str]] = {}
    for a in sevs:
        norm.setdefault(a.lower(), []).append(a)
    ops: dict[str, set[str]] = {}
    for asg in (assignments or []):
        op = asg.get("operator_id") or ""
        tval = (asg.get("target_value") or "").strip()
        if not op or not tval:
            continue
        if (asg.get("target_type") or "").strip().lower() == "cve":
            cve = tval.upper()
            for a, cs in cves.items():
                if cve in cs:
                    ops.setdefault(a, set()).add(op)
        else:
            for a in norm.get(tval.lower(), ()):
                ops.setdefault(a, set()).add(op)

    rows = []
    for asset, sv in sevs.items():
        worst = _worst(sv)
        is_kev = kev.get(asset, False)
        rows.append({
            "asset": asset,
            "tech": sorted(tech.get(asset, set())),
            "cves": sorted(cves.get(asset, set())),
            "kev": is_kev,
            "worst": worst,
            "count": len(sv),
            "priority": _priority(worst, len(sv), is_kev),
            "operators": sorted(ops.get(asset, set())),
        })

    # Command attribution + command-only cards (only when a command log is supplied, so the
    # finding-only grid is byte-for-byte unchanged for callers that don't pass commands).
    if commands is not None:
        cmd_list = list(commands)
        asset_ids = {r["asset"]: _asset_identities(r["asset"], _merge_host(by_asset.get(r["asset"], [])))
                     for r in rows}
        _cmd_counts: dict[str, int] = {}
        unmatched: list[dict] = []
        for c in cmd_list:
            cids = _cmd_identities(c)
            hit = [a for a, ids in asset_ids.items() if cids & ids]
            if hit:
                for a in hit:
                    _cmd_counts[a] = _cmd_counts.get(a, 0) + 1
            else:
                unmatched.append(c)
        for r in rows:
            r["command_count"] = _cmd_counts.get(r["asset"], 0)
            r["command_only"] = False
        # Group each unmatched command by its canonical identity (resolved IP preferred) into a
        # synthetic command-only card so the target is still reachable in the grid.
        groups: dict[str, list[dict]] = {}
        for c in unmatched:
            canon = _cmd_canonical(c)
            if canon:
                groups.setdefault(canon, []).append(c)
        for canon, cs in groups.items():
            ops_c = sorted({o for c in cs for o in (c.get("reported_by") or [])})
            rows.append({
                "asset": canon, "tech": [], "cves": [], "kev": False, "worst": "unknown",
                "count": 0, "priority": _priority("unknown", 0, False),
                "operators": ops_c, "command_count": len(cs), "command_only": True,
            })

    # Highest priority first; ties broken by worst severity then name for a stable order.
    rows.sort(key=lambda r: (-r["priority"], _SEV_RANK.get(r["worst"], 5), r["asset"].lower()))
    return rows


# Per-finding enrichment the client pushed into `data` — surfaced on the detail view so
# the CP shows what a lead would see on the HC's Active host panel (minus what the CP was
# never sent, e.g. live screenshots). Only non-empty values are included.
_DETAIL_FIELDS = ("endpoint", "category", "description", "remediation", "evidence",
                  "command", "cvss", "epss", "cwe", "attack_technique_id",
                  "exploitable", "verified", "first_seen", "created_at")


def _merge_host(findings: Iterable[dict]) -> dict:
    """Fold the per-asset host blob the client pushed into `data['host']` across an
    asset's findings into one dict. The HC attaches the host blob to ONE carrier finding
    per asset (its lowest-fingerprint finding), not every finding, so there is normally a
    single contributor — but we still merge defensively (first non-empty value wins per
    field) so a re-key or a partial push can never blank out a field another finding
    carried. Returns {} when no finding carries host data — the caller omits the key."""
    # FINGERPRINT order so the current carrier (the asset's lowest-fingerprint finding, which the
    # HC attaches the fresh blob to) is seen first; its fields then win over a stale blob left on a
    # finding that used to be the carrier before a re-key.
    merged: dict = {}
    for f in sorted(findings, key=lambda x: str(x.get("fingerprint") or "")):
        data = f.get("data")
        if not isinstance(data, dict):
            continue
        host = data.get("host")
        if not isinstance(host, dict):
            continue
        for k, v in host.items():
            if k in merged:
                continue
            if v in (None, "", [], {}):
                continue
            merged[k] = v
    return merged


def asset_detail(findings: Iterable[dict], asset: str,
                 assignments: Iterable[dict] | None = None,
                 commands: Iterable[dict] | None = None) -> dict | None:
    """Everything the CP holds about ONE asset: its grid summary row plus every finding
    on it (most-severe first) with the enrichment folded into `data`. Case-insensitive
    asset match.

    `commands`: the engagement's pushed command log. When given, every operator-run command whose
    resolved host/IP/URL matches this asset is attached under `commands` (oldest first) so the
    modal's Scan Output can show what was run against it — including ad-hoc command-tab runs the
    recon funnel never produced. A command-only target (commands but no findings) still returns a
    minimal card instead of None, so it is reachable. When omitted, behaviour is unchanged: the
    asset needs a finding or the result is None (a 404 for the caller).

    Each finding: title, severity, source, cve_ids, reported_by, last_seen, plus any
    non-empty _DETAIL_FIELDS (endpoint, description, remediation, evidence, cvss, ...)."""
    key = (asset or "").strip().lower()
    if not key:
        return None
    mine = [f for f in findings if (f.get("asset") or "").strip().lower() == key]
    host = _merge_host(mine) if mine else {}

    matched_cmds: list[dict] = []
    if commands is not None:
        ids = _asset_identities(asset, host)
        matched_cmds = [c for c in commands if _cmd_identities(c) & ids]

    if not mine and not matched_cmds:
        return None

    if mine:
        grid = asset_grid(mine, assignments)     # exactly one summary row for this asset
        summary = grid[0] if grid else {"asset": asset}
    else:
        # Command-only asset: no finding carries it, so synthesize the minimal card the grid would.
        ops = sorted({o for c in matched_cmds for o in (c.get("reported_by") or [])})
        summary = {"asset": asset, "tech": [], "cves": [], "kev": False, "worst": "unknown",
                   "count": 0, "priority": _priority("unknown", 0, False),
                   "operators": ops, "command_only": True}

    items: list[dict] = []
    for f in mine:
        data = f.get("data") if isinstance(f.get("data"), dict) else {}
        item = {
            "fingerprint": f.get("fingerprint") or "",   # lets the dashboard offer a per-finding withdraw
            "title": f.get("title") or "",
            "severity": _sev(f.get("severity")),
            "source": f.get("source") or "",
            "cve_ids": _cves_of(data),
            "reported_by": sorted(f.get("reported_by") or []),
            "last_seen": f.get("last_seen") or "",
        }
        for k in _DETAIL_FIELDS:
            v = data.get(k)
            if v not in (None, "", [], {}):
                item[k] = v
        items.append(item)
    items.sort(key=lambda r: _SEV_RANK.get(r["severity"], 5))
    summary["findings"] = items
    if host:
        summary["host"] = host
    if commands is not None:
        summary["commands"] = _shape_commands(matched_cmds)
    return summary
