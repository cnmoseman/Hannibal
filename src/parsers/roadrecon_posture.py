"""RoadRecon environment-posture extraction.

Pulls CA policies, OAuth grants, device stats, tenant settings, PIM-eligible
roles, and privileged-access groups from a RoadRecon SQLite database. This
supplements the per-target scoring in roadrecon.py with environmental context
that shapes which attack paths are viable.
"""
from __future__ import annotations

import json
import sqlite3
from typing import Any

from src.parsers.roadrecon import _open, _tables, _jload


def _rows(conn: sqlite3.Connection, table: str, present: set[str]) -> list[dict]:
    if table not in present:
        return []
    return [dict(r) for r in conn.execute(f'SELECT * FROM "{table}"')]


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    """Column names of a table — RoadRecon's schema varies across versions, so
    callers must check a column exists before querying it."""
    try:
        return {r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')}
    except sqlite3.Error:
        return set()


def _user_lookup(conn: sqlite3.Connection, present: set[str]) -> dict[str, str]:
    """objectId → userPrincipalName for resolving excluded user GUIDs."""
    if "Users" not in present:
        return {}
    return {
        str(r["objectId"]): str(r["userPrincipalName"] or r["displayName"] or str(r["objectId"])[:8])
        for r in conn.execute("SELECT objectId, userPrincipalName, displayName FROM Users")
    }


def _parse_ca_policies(conn: sqlite3.Connection, present: set[str],
                       users: dict[str, str]) -> dict[str, Any]:
    """Extract Conditional Access policy analysis."""
    if "Policys" not in present:
        return {}

    mfa_policies: list[dict] = []
    reporting_mfa: list[dict] = []
    has_universal_mfa = False

    for p in conn.execute("SELECT * FROM Policys WHERE policyType=18"):
        d = dict(p)
        name = d.get("displayName", "?")
        details_raw = _jload(d.get("policyDetail"))
        if not isinstance(details_raw, list):
            continue
        for det_str in details_raw:
            if isinstance(det_str, str):
                # Attacker-controlled SQLite value — a bad element must skip, not crash
                # the whole upload parse with an uncaught JSONDecodeError (audit M10).
                try:
                    det = json.loads(det_str)
                except (ValueError, TypeError):
                    continue
            else:
                det = det_str
            if not isinstance(det, dict):
                continue
            state = det.get("State", "?")
            controls = []
            for c in (det.get("Controls") or []):
                controls.extend(c.get("Control", []) if isinstance(c, dict) else [])
            if "Mfa" not in controls:
                continue

            cond_users = (det.get("Conditions") or {}).get("Users") or {}
            inc = cond_users.get("Include") or []
            exc = cond_users.get("Exclude") or []

            scope_parts = []
            is_all_users = False
            for item in inc:
                if isinstance(item, dict):
                    if "Users" in item and "All" in item["Users"]:
                        scope_parts.append("All users")
                        is_all_users = True
                    elif "Users" in item:
                        scope_parts.append(f"{len(item['Users'])} users")
                    if "Roles" in item:
                        scope_parts.append(f"{len(item['Roles'])} roles")
                    if "Groups" in item:
                        scope_parts.append(f"{len(item['Groups'])} groups")
                    if "GuestsOrExternalUsers" in item:
                        scope_parts.append("Guests/External")

            apps_cond = (det.get("Conditions") or {}).get("Applications") or {}
            apps_inc = apps_cond.get("Include") or []
            is_all_apps = any(
                isinstance(a, dict) and "Applications" in a and "All" in a["Applications"]
                for a in apps_inc
            )

            exc_count = 0
            exc_names: list[str] = []
            for item in exc:
                if isinstance(item, dict):
                    if "Users" in item:
                        for uid in item["Users"][:3]:
                            exc_names.append(users.get(uid, uid[:8]))
                        exc_count += len(item["Users"])
                    if "Roles" in item:
                        exc_count += len(item["Roles"])
                    if "Groups" in item:
                        exc_count += len(item["Groups"])

            row = {
                "name": name,
                "state": state,
                "scope": ", ".join(scope_parts) or "unspecified",
                "exclusions": exc_count,
                "excluded_sample": exc_names[:3],
            }
            conditions = det.get("Conditions") or {}
            has_extra_conditions = any(
                k in conditions for k in
                ("SignInRisks", "UserRisks", "DevicePlatforms", "ClientTypes", "Devices")
            )
            if not is_all_apps:
                row["scope"] += " (specific apps only)"
            if has_extra_conditions:
                row["scope"] += " (conditional)"

            if state == "Enabled":
                mfa_policies.append(row)
                if is_all_users and is_all_apps and exc_count <= 1 and not has_extra_conditions:
                    has_universal_mfa = True
            elif state == "Reporting":
                reporting_mfa.append(row)

    # Per-user exclusion map across ALL CA policies (not just MFA)
    excluded_policies: dict[str, list[str]] = {}
    for link_table in ("lnk_policy_user_exclude",):
        if link_table not in present:
            continue
        for r in conn.execute(f"""
            SELECT e.User, p.displayName
            FROM "{link_table}" e
            JOIN Policys p ON e.Policy = p.objectId
            WHERE p.policyType=18
        """):
            uid, pname = r[0], r[1] or "?"
            upn = users.get(uid, uid[:8])
            excluded_policies.setdefault(upn, []).append(pname)

    top_excluded = sorted(
        ({"upn": k, "count": len(v), "policies": sorted(set(v))}
         for k, v in excluded_policies.items()),
        key=lambda x: x["count"], reverse=True,
    )

    return {
        "enforced_mfa": mfa_policies,
        "reporting_mfa": reporting_mfa,
        "has_universal_mfa": has_universal_mfa,
        "top_excluded": top_excluded,
    }


def _parse_oauth_grants(conn: sqlite3.Connection, present: set[str]) -> list[dict]:
    """Find dangerous AllPrincipals delegated permission grants."""
    if "OAuth2PermissionGrants" not in present:
        return []

    sp_names: dict[str, str] = {}
    if "ServicePrincipals" in present:
        for r in conn.execute("SELECT objectId, displayName FROM ServicePrincipals"):
            sp_names[str(r[0])] = str(r[1] or r[0][:12])

    dangerous_kw = (
        "Mail.ReadWrite", "Mail.Send", "Files.ReadWrite", "Directory.ReadWrite",
        "User.ReadWrite", "MailboxSettings.ReadWrite", "Group.ReadWrite",
        "RoleManagement", "AppRoleAssignment",
    )
    results: list[dict] = []
    for g in conn.execute("SELECT * FROM OAuth2PermissionGrants WHERE consentType='AllPrincipals'"):
        scopes = (g["scope"] or "").strip().split()
        bad = [s for s in scopes if any(d in s for d in dangerous_kw)]
        if bad:
            results.append({
                "app": sp_names.get(g["clientId"], g["clientId"][:12]),
                "resource": sp_names.get(g["resourceId"], g["resourceId"][:12]),
                "scopes": bad,
            })
    results.sort(key=lambda r: -len(r["scopes"]))
    return results


def _parse_devices(conn: sqlite3.Connection, present: set[str]) -> dict[str, Any] | None:
    if "Devices" not in present:
        return None
    total = conn.execute("SELECT COUNT(*) FROM Devices WHERE accountEnabled=1").fetchone()[0]
    if total == 0:
        return None
    managed = conn.execute(
        "SELECT COUNT(*) FROM Devices WHERE accountEnabled=1 AND (isManaged=1 OR isManaged='true')"
    ).fetchone()[0]
    compliant = conn.execute(
        "SELECT COUNT(*) FROM Devices WHERE accountEnabled=1 AND (isCompliant=1 OR isCompliant='true')"
    ).fetchone()[0]
    trust: dict[str, int] = {}
    for r in conn.execute(
        "SELECT deviceTrustType, COUNT(*) FROM Devices WHERE accountEnabled=1 GROUP BY deviceTrustType ORDER BY COUNT(*) DESC"
    ):
        trust[r[0] or "None"] = r[1]
    return {"total": total, "managed": managed, "compliant": compliant, "trust_types": trust}


def _parse_tenant(conn: sqlite3.Connection, present: set[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "AuthorizationPolicys" in present:
        ap = conn.execute("SELECT * FROM AuthorizationPolicys").fetchone()
        if ap:
            d = dict(ap)
            out["block_msol_powershell"] = bool(d.get("blockMsolPowerShell"))
            out["allow_invites_from"] = d.get("allowInvitesFrom")
            out["guest_user_role_id"] = d.get("guestUserRoleId")
            out["allow_email_join"] = bool(d.get("allowEmailVerifiedUsersToJoinOrganization"))
            out["sspr_enabled"] = bool(d.get("allowedToUseSSPR"))
            perms = _jload(d.get("defaultUserRolePermissions"))
            if isinstance(perms, dict):
                out["users_can_create_apps"] = perms.get("allowedToCreateApps", False)
                out["users_can_create_groups"] = perms.get("allowedToCreateSecurityGroups", False)
            consent = _jload(d.get("permissionGrantPolicyIdsAssignedToDefaultUserRole"))
            if isinstance(consent, list):
                out["user_consent_policy"] = ", ".join(str(c) for c in consent)

    if "TenantDetails" in present:
        td = conn.execute("SELECT * FROM TenantDetails").fetchone()
        if td:
            d = dict(td)
            out["tenant_name"] = d.get("displayName")
            out["security_defaults"] = d.get("securityDefaults")
            out["dir_sync_enabled"] = bool(d.get("dirSyncEnabled"))
    return out


def _parse_pim_eligible(conn: sqlite3.Connection, present: set[str],
                        users: dict[str, str]) -> list[dict]:
    if "EligibleRoleAssignments" not in present:
        return []
    role_names: dict[str, str] = {}
    if "RoleDefinitions" in present:
        for r in conn.execute("SELECT objectId, displayName FROM RoleDefinitions"):
            role_names[str(r[0])] = str(r[1])

    results: list[dict] = []
    for r in _rows(conn, "EligibleRoleAssignments", present):
        pid = r.get("principalId") or ""
        rid = r.get("roleDefinitionId") or ""
        results.append({
            "principal": users.get(pid, pid[:12]),
            "role": role_names.get(rid, rid[:12]),
        })
    return results


def _parse_privileged_groups(conn: sqlite3.Connection, present: set[str],
                             users: dict[str, str]) -> list[dict]:
    if "Groups" not in present:
        return []
    # Role-assignable groups are identified by the isAssignableToRole column, which
    # older RoadRecon schema versions don't have. Without it we can't tell which
    # groups are privileged — degrade to "none found" rather than crash.
    if "isAssignableToRole" not in _columns(conn, "Groups"):
        return []

    sp_names: dict[str, str] = {}
    if "ServicePrincipals" in present:
        for r in conn.execute("SELECT objectId, displayName FROM ServicePrincipals"):
            sp_names[str(r[0])] = str(r[1] or r[0][:12])

    group_names: dict[str, str] = {}
    for r in conn.execute("SELECT objectId, displayName FROM Groups"):
        group_names[str(r[0])] = str(r[1] or r[0][:12])

    results: list[dict] = []
    for g in conn.execute(
        "SELECT objectId, displayName FROM Groups WHERE isAssignableToRole=1 OR isAssignableToRole='true'"
    ):
        gid = str(g[0])
        member_list: list[dict] = []
        if "lnk_group_member_user" in present:
            for r in conn.execute('SELECT "User" FROM lnk_group_member_user WHERE "Group"=?', (gid,)):
                uid = str(r[0])
                member_list.append({"name": users.get(uid, uid[:12]), "type": "user"})
        if "lnk_group_member_serviceprincipal" in present:
            for r in conn.execute('SELECT "ServicePrincipal" FROM lnk_group_member_serviceprincipal WHERE "Group"=?', (gid,)):
                spid = str(r[0])
                member_list.append({"name": sp_names.get(spid, spid[:12]), "type": "sp"})
        if "lnk_group_member_group" in present:
            for r in conn.execute('SELECT "childGroup" FROM lnk_group_member_group WHERE "Group"=?', (gid,)):
                cid = str(r[0])
                member_list.append({"name": group_names.get(cid, cid[:12]), "type": "group"})
        results.append({"name": g[1], "members": len(member_list), "member_list": member_list})
    results.sort(key=lambda r: -r["members"])
    return results


def extract_posture(raw: bytes) -> dict[str, Any] | None:
    """Extract environment posture data from a RoadRecon SQLite database.

    Returns None if the DB doesn't contain the expected tables.
    """
    try:
        conn, close = _open(raw)
    except sqlite3.Error:
        return None
    try:
        present = _tables(conn)
        users = _user_lookup(conn, present)
        ca = _parse_ca_policies(conn, present, users)
        oauth = _parse_oauth_grants(conn, present)
        devices = _parse_devices(conn, present)
        tenant = _parse_tenant(conn, present)
        pim = _parse_pim_eligible(conn, present, users)
        priv_groups = _parse_privileged_groups(conn, present, users)

        if not ca and not oauth and not devices and not tenant:
            return None

        return {
            "ca_policies": ca,
            "oauth_grants": oauth,
            "devices": devices,
            "tenant": tenant,
            "pim_eligible": pim,
            "privileged_groups": priv_groups,
        }
    finally:
        close()
