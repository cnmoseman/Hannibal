"""HTML rendering for the environment-posture section of the parser report."""
from __future__ import annotations

from src.api.routes.osint import _esc


def _table(headers: list[str], rows: list[str], title: str, count: int | None = None) -> str:
    """Build a titled posture table from prebuilt <tr> row strings."""
    if not rows:
        return ""
    suffix = f" ({count})" if count is not None else ""
    head = "".join(f"<th>{_esc(h)}</th>" for h in headers)
    return (
        f"<div class='ptbl-wrap'>"
        f"<h4 class='ptbl-title'>{_esc(title)}{suffix}</h4>"
        f"<table class='ptbl'><thead><tr>{head}</tr></thead><tbody>"
        f"{''.join(rows)}</tbody></table></div>"
    )


def _indicator(label: str, ok: bool) -> str:
    color = "--green" if ok else "--red"
    return (f"<span class='ind'><span class='pc-dot' style='background:var({color})'></span>"
            f"{_esc(label)}</span>")


def posture_html(posture: dict | None) -> str:
    """Render the environment posture section for the HTML report."""
    if not posture:
        return ""
    h: list[str] = []

    ca = posture.get("ca_policies") or {}
    oauth = posture.get("oauth_grants") or []
    devices = posture.get("devices")
    tenant = posture.get("tenant") or {}
    pim = posture.get("pim_eligible") or []
    priv_groups = posture.get("privileged_groups") or []

    # ── Quick indicators row ──
    inds: list[str] = []
    if ca:
        inds.append(_indicator(
            "Universal MFA enforced" if ca.get("has_universal_mfa") else "No universal MFA",
            ca.get("has_universal_mfa", False)))
    msol = bool(tenant.get("block_msol_powershell"))
    inds.append(_indicator("MSOL PowerShell blocked" if msol else "MSOL PowerShell allowed", msol))
    sd = tenant.get("security_defaults")
    inds.append(_indicator("Security Defaults on" if sd else "Security Defaults off", bool(sd)))
    if devices and devices.get("total"):
        pct_m = 100 * devices["managed"] // devices["total"]
        pct_c = 100 * devices["compliant"] // devices["total"]
        inds.append(_indicator(f"{pct_m}% managed", pct_m > 80))
        inds.append(_indicator(f"{pct_c}% compliant", pct_c > 60))
    if inds:
        h.append(f"<div class='ind-row'>{''.join(inds)}</div>")

    # ── CA · MFA Policies table ──
    if ca:
        enforced = ca.get("enforced_mfa") or []
        reporting = ca.get("reporting_mfa") or []
        rows: list[str] = []
        for p in reporting:
            rows.append(
                f"<tr><td><span class='pc-warn'>REPORT</span></td>"
                f"<td class='pname'>{_esc(p['name'])}</td>"
                f"<td>{_esc(p['scope'])}</td>"
                f"<td class='num'>{_esc(p.get('exclusions', 0)) if p.get('exclusions') else '—'}</td></tr>"
            )
        for p in enforced:
            exc = p.get("exclusions", 0)
            exc_cell = f"<span class='pc-warn'>{exc}</span>" if exc else "—"
            rows.append(
                f"<tr><td><span class='pc-ok'>ENFORCED</span></td>"
                f"<td class='pname'>{_esc(p['name'])}</td>"
                f"<td>{_esc(p['scope'])}</td>"
                f"<td class='num'>{exc_cell}</td></tr>"
            )
        h.append(_table(
            ["State", "Policy", "Scope", "Excl"], rows,
            "Conditional Access · MFA Policies", len(rows)))

        # ── Excluded Users table ──
        excluded = ca.get("top_excluded") or []
        rows = []
        for e in excluded:
            policies = e.get("policies") or []
            pol_html = ("<br>".join(f"<span class='pc-dim'>·</span> {_esc(pn)}" for pn in policies)
                        if policies else "—")
            rows.append(
                f"<tr><td><span class='pc-bad'>✕</span> {_esc(e['upn'])}</td>"
                f"<td class='num'>{_esc(e['count'])}</td>"
                f"<td>{pol_html}</td></tr>"
            )
        h.append(_table(
            ["User (UPN)", "# Policies", "Excluded From"], rows,
            "Top CA-Excluded Users", len(rows)))

    # ── OAuth Grants table ──
    if oauth:
        rows = []
        for g in oauth:
            scopes_html = " ".join(f"<span class='pc-badge warn'>{_esc(s)}</span>" for s in g["scopes"])
            rows.append(
                f"<tr><td class='pname'>{_esc(g['app'])}</td>"
                f"<td>{_esc(g['resource'])}</td>"
                f"<td>{scopes_html}</td></tr>"
            )
        h.append(_table(
            ["Application", "Resource", "Scopes (AllPrincipals)"], rows,
            "Dangerous AllPrincipals OAuth Grants", len(rows)))

    # ── Device Posture table ──
    if devices and devices.get("total"):
        total = devices["total"]
        pct_m = 100 * devices["managed"] // total
        pct_c = 100 * devices["compliant"] // total
        bar_m = (f"<span class='pc-bar' style='width:{pct_m}px;"
                 f"background:var({'--green' if pct_m > 60 else '--yellow'})'></span>")
        bar_c = (f"<span class='pc-bar' style='width:{pct_c}px;"
                 f"background:var({'--green' if pct_c > 50 else '--yellow'})'></span>")
        rows = [
            f"<tr><td>Total active devices</td><td class='num'>{total:,}</td><td>—</td></tr>",
            f"<tr><td>Managed</td><td class='num'>{devices['managed']:,}</td><td>{bar_m} {pct_m}%</td></tr>",
            f"<tr><td>Compliant</td><td class='num'>{devices['compliant']:,}</td><td>{bar_c} {pct_c}%</td></tr>",
        ]
        for k, v in (devices.get("trust_types") or {}).items():
            rows.append(f"<tr><td>{_esc(k)} (trust type)</td><td class='num'>{v:,}</td><td>—</td></tr>")
        h.append(_table(["Metric", "Count", "Coverage"], rows, "Device Posture"))

    # ── PIM-Eligible Roles table ──
    if pim:
        rows = [f"<tr><td class='pname'>{_esc(p['principal'])}</td><td>{_esc(p['role'])}</td></tr>"
                for p in pim]
        h.append(_table(["Principal", "Eligible Role"], rows, "PIM-Eligible Roles", len(rows)))

    # ── Role-Assignable Groups table ──
    if priv_groups:
        rows = []
        for g in priv_groups:
            ml = g.get("member_list") or []
            if ml:
                lines: list[str] = []
                for m in ml:
                    lbl = {"user": "USR", "sp": "SP", "group": "GRP"}.get(m.get("type", ""), "?")
                    lines.append(f"<span class='pc-badge'>{lbl}</span> {_esc(m['name'])}")
                members_html = "<br>".join(lines)
            else:
                members_html = "<span class='pc-dim'>—</span>"
            rows.append(
                f"<tr><td class='pname'>{_esc(g['name'])}</td>"
                f"<td class='num'>{_esc(g['members'])}</td>"
                f"<td>{members_html}</td></tr>"
            )
        h.append(_table(
            ["Group", "Members", "Member List"], rows,
            "Role-Assignable Groups", len(rows)))

    # ── Tenant Settings table ──
    if tenant:
        rows = []

        def trow(setting: str, value: str, warn: bool = False) -> str:
            cls = " class='pc-warn'" if warn else ""
            return f"<tr><td>{_esc(setting)}</td><td{cls}>{_esc(value)}</td></tr>"

        tn = tenant.get("tenant_name")
        if tn:
            rows.append(trow("Tenant name", str(tn)))
        if "allow_email_join" in tenant:
            v = tenant.get("allow_email_join")
            rows.append(trow("Email-verified join", "allowed" if v else "blocked", warn=bool(v)))
        inv = tenant.get("allow_invites_from")
        if inv:
            rows.append(trow("Guest invites from", str(inv)))
        if "sspr_enabled" in tenant:
            rows.append(trow("Self-service password reset", "enabled" if tenant.get("sspr_enabled") else "disabled"))
        if "dir_sync_enabled" in tenant:
            rows.append(trow("Directory sync", "enabled" if tenant.get("dir_sync_enabled") else "disabled"))
        if "users_can_create_apps" in tenant:
            v = tenant.get("users_can_create_apps")
            rows.append(trow("Users can create apps", "yes" if v else "no", warn=bool(v)))
        if "users_can_create_groups" in tenant:
            v = tenant.get("users_can_create_groups")
            rows.append(trow("Users can create groups", "yes" if v else "no", warn=bool(v)))
        if rows:
            h.append(_table(["Setting", "Value"], rows, "Tenant Settings"))

    return "".join(h)
