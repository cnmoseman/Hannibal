"""RoadRecon (ROADtools) SQLite parser — Entra ID / Azure AD attack-surface triage.

RoadRecon dumps Entra ID into a SQLite database (`roadrecon.db`) via a SQLAlchemy
model (legacy Azure-AD-Graph field naming). It is the SAME data domain as
AzureHound, so rather than reinvent scoring we read the DB and emit the SAME
`Target` findings using AzureHound's vocabulary — privileged directory roles
(incl. Global Admin + group inheritance), dangerous MS Graph application
permissions, ownership ("hidden admin") escalation, app/SP credentials, guests,
and stale passwords. Output therefore flows through the identical
merge → attack-path → rank → report pipeline, so all three sources are
consistent and comparable.

Schema facts (introspected at runtime, every table/column gated on presence so
old/partial DBs don't crash) — source: dirkjanm/ROADtools roadlib/metadef/database.py:
  * PK is `objectId` on every entity; link tables are `lnk_<parent>_<rel>_<child>`
    with two objectId columns (parent first, child second).
  * Directory-role assignment = DirectoryRoles row (roleTemplateId) + members via
    lnk_role_member_{user,serviceprincipal,group}.
  * AppRoleAssignments.id holds the app-role GUID (no `appRoleId` column); resolve
    it to a permission name via the resource SP's `appRoles` JSON.
  * Federated identity credentials are NOT collected by RoadRecon — that finding
    category is simply absent (a data gap, not a stub).
"""
from __future__ import annotations

import json
import sqlite3

from src.parsers.common import Target, years_since_iso
from src.parsers.azurehound import (
    PRIVILEGED_ROLES, DANGEROUS_GRAPH_PERMS, GRAPH_APP_ID, _GLOBAL_ADMIN,
    _STALE_YEARS, _stale_reason, _expand_group,
)

SQLITE_MAGIC = b"SQLite format 3\x00"

# Dangerous MS Graph permissions keyed by NAME (resolved from the tenant's own
# appRoles), reusing AzureHound's weights/severity/attack text verbatim.
_DANGEROUS_BY_NAME = {meta[0]: meta[1:] for meta in DANGEROUS_GRAPH_PERMS.values()}


def _open(raw: bytes):
    """Open the uploaded bytes as a read-only SQLite connection. Returns
    (conn, cleanup). Prefers in-memory deserialize (no disk); falls back to a
    temp file that cleanup() removes."""
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    try:
        conn.deserialize(raw)  # Python 3.11+
        return conn, conn.close
    except (AttributeError, sqlite3.Error):
        conn.close()
    import os
    import tempfile
    fd, path = tempfile.mkstemp(suffix=".db")
    os.write(fd, raw)
    os.close(fd)
    c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row

    def cleanup():
        c.close()
        try:
            os.unlink(path)
        except OSError:
            pass
    return c, cleanup


def _tables(conn) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def classify(raw: bytes) -> str:
    """Classify an uploaded blob: 'roadrecon' | 'other-sqlite' | 'unreadable' |
    'not-sqlite'. 'unreadable' usually means a truncated/corrupt upload (SQLite
    can't read its page structure) — distinct from a valid-but-non-RoadRecon DB."""
    if raw[:16] != SQLITE_MAGIC:
        return "not-sqlite"
    try:
        conn, close = _open(raw)
    except sqlite3.Error:
        return "unreadable"
    try:
        try:
            t = _tables(conn)
        except sqlite3.Error:
            return "unreadable"
    finally:
        close()
    if "ServicePrincipals" in t and "DirectoryRoles" in t and ("Users" in t or "TenantDetails" in t):
        return "roadrecon"
    return "other-sqlite"


def is_roadrecon(raw: bytes) -> bool:
    """True for a SQLite DB carrying RoadRecon's characteristic tables."""
    return classify(raw) == "roadrecon"


def _jload(v):
    """RoadRecon stores list/dict columns as JSON text — decode to a list/dict."""
    if isinstance(v, (list, dict)):
        return v
    if not v:
        return None
    try:
        return json.loads(v)
    except (ValueError, TypeError):
        return None


def _rows(conn, table: str, present: set[str]) -> list[dict]:
    if table not in present:
        return []
    return [dict(r) for r in conn.execute(f'SELECT * FROM "{table}"')]


def _link_pairs(conn, table: str, present: set[str]) -> list[tuple[str, str]]:
    """Return (parentObjectId, childObjectId) for a lnk_* table, by column
    position so we don't depend on the entity-name column convention."""
    if table not in present:
        return []
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info('{table}')")]
    if len(cols) < 2:
        return []
    out = []
    for r in conn.execute(f'SELECT "{cols[0]}", "{cols[1]}" FROM "{table}"'):
        a, b = r[0], r[1]
        if a and b:
            out.append((str(a), str(b)))
    return out


def parse_roadrecon(raw: bytes, targets: list[Target], stats: dict) -> None:
    """Read a RoadRecon .db and append scored Targets (AzureHound-compatible)."""
    conn, close = _open(raw)
    try:
        present = _tables(conn)

        id_index: dict[str, tuple[str, str]] = {}   # objectId → (name, target-type)
        user_enabled: dict[str, bool] = {}
        user_isguest: dict[str, bool] = {}
        sp_type: dict[str, str] = {}
        appid_to_spoid: dict[str, str] = {}
        graph_sp_oid: str | None = None
        graph_approles: dict[str, str] = {}         # appRole.id → appRole.value (Graph SP)
        app_creds: dict[str, int] = {}
        app_oid: dict[str, str] = {}
        guests: list[tuple[str, bool, str]] = []
        stale_users: list[tuple[str, float, str]] = []

        # ── Users ──
        for u in _rows(conn, "Users", present):
            oid = str(u.get("objectId") or "")
            if not oid:
                continue
            name = u.get("userPrincipalName") or u.get("displayName") or oid
            id_index[oid] = (str(name), "az-user")
            enabled = bool(u.get("accountEnabled", True))
            is_guest = str(u.get("userType", "") or "").lower() == "guest"
            user_enabled[oid] = enabled
            user_isguest[oid] = is_guest
            if is_guest:
                guests.append((str(name), enabled, oid))
            if enabled:
                yrs = years_since_iso(u.get("lastPasswordChangeDateTime"))
                if yrs is not None and yrs >= _STALE_YEARS:
                    stale_users.append((str(name), yrs, oid))
        stats["users"] = len(user_enabled)

        # ── Groups ──
        groups_rows = _rows(conn, "Groups", present)
        for grp in groups_rows:
            oid = str(grp.get("objectId") or "")
            if oid:
                id_index[oid] = (str(grp.get("displayName") or oid), "az-group")
        stats["groups"] = len(groups_rows)

        # ── Devices ──
        for dev in _rows(conn, "Devices", present):
            oid = str(dev.get("objectId") or "")
            if oid:
                id_index[oid] = (str(dev.get("displayName") or oid), "az-device")

        # ── Service principals + applications (names, types, creds, Graph SP) ──
        def _cred_count(row: dict) -> int:
            return len(_jload(row.get("passwordCredentials")) or []) + \
                   len(_jload(row.get("keyCredentials")) or [])

        sp_rows = _rows(conn, "ServicePrincipals", present)
        for sp in sp_rows:
            oid = str(sp.get("objectId") or "")
            if not oid:
                continue
            name = sp.get("displayName") or sp.get("appDisplayName") or oid
            id_index[oid] = (str(name), "az-sp")
            appid = str(sp.get("appId") or "")
            sp_type[oid] = str(sp.get("servicePrincipalType") or "")
            if appid:
                appid_to_spoid[appid] = oid
                if appid.lower() == GRAPH_APP_ID:
                    graph_sp_oid = oid
                    for ar in (_jload(sp.get("appRoles")) or []):
                        if isinstance(ar, dict) and ar.get("id") and ar.get("value"):
                            graph_approles[str(ar["id"])] = str(ar["value"])
            n = _cred_count(sp)
            if n:
                app_creds[str(name)] = max(app_creds.get(str(name), 0), n)
                app_oid[str(name)] = oid
        stats["serviceprincipals"] = len(sp_rows)

        for app in _rows(conn, "Applications", present):
            oid = str(app.get("objectId") or "")
            if not oid:
                continue
            name = app.get("displayName") or oid
            id_index.setdefault(oid, (str(name), "az-app"))
            n = _cred_count(app)
            if n:
                app_creds[str(name)] = max(app_creds.get(str(name), 0), n)
                app_oid.setdefault(str(name), oid)

        # ── Group membership (for nested expansion of role-holding groups) ──
        group_members: dict[str, list[dict]] = {}

        def _add_member(gid: str, mid: str, mtype: str):
            nm = id_index.get(mid, (mid, mtype))[0]
            group_members.setdefault(gid, []).append({"id": mid, "name": nm, "type": mtype})

        for gid, uid in _link_pairs(conn, "lnk_group_member_user", present):
            _add_member(gid, uid, "az-user")
        for gid, spid in _link_pairs(conn, "lnk_group_member_serviceprincipal", present):
            _add_member(gid, spid, "az-sp")
        for gid, child in _link_pairs(conn, "lnk_group_member_group", present):
            _add_member(gid, child, "az-group")   # nested → _expand_group recurses

        # ── Directory-role assignments → holders (principalId, roleTemplateId) ──
        role_by_oid: dict[str, str] = {}   # DirectoryRole.objectId → roleTemplateId
        for dr in _rows(conn, "DirectoryRoles", present):
            oid = str(dr.get("objectId") or "")
            rtid = str(dr.get("roleTemplateId") or "").lower()
            if oid and rtid:
                role_by_oid[oid] = rtid

        holders: list[tuple[str, str]] = []   # (principalId, roleTemplateId)
        for link in ("lnk_role_member_user", "lnk_role_member_serviceprincipal", "lnk_role_member_group"):
            for role_oid, pid in _link_pairs(conn, link, present):
                rtid = role_by_oid.get(role_oid)
                if rtid and rtid in PRIVILEGED_ROLES:
                    holders.append((pid, rtid))

        # ── Dangerous MS Graph app-permissions (resolve appRole id → name) ──
        graph_perm_names: dict[str, list[str]] = {}   # SP objectId → [perm name, …]
        if graph_sp_oid:
            for ara in _rows(conn, "AppRoleAssignments", present):
                if str(ara.get("resourceId") or "") != graph_sp_oid:
                    continue
                pid = str(ara.get("principalId") or "")
                perm = graph_approles.get(str(ara.get("id") or ""))
                if pid and perm and perm in _DANGEROUS_BY_NAME:
                    lst = graph_perm_names.setdefault(pid, [])
                    if perm not in lst:
                        lst.append(perm)

        # ── Per-principal context (mirrors AzureHound) ──
        def _apply_context(t: Target, pid: str, name: str) -> None:
            nm = str(name or "")
            if pid and pid in user_enabled and not user_enabled[pid]:
                t.enabled = False
                t.add("Account is DISABLED but still carries this role — re-enabling it (any User/"
                      "Helpdesk Administrator can) instantly restores the privilege.", 0, "low")
                t.tag("disabled-privileged")
            if pid and user_isguest.get(pid):
                t.add("Holder is an EXTERNAL guest — directory privilege on an identity that lives in "
                      "another, possibly attacker-controlled, tenant.", 6, "high")
                t.tag("guest-privileged")
            if sp_type.get(pid) == "ManagedIdentity":
                t.add("Managed-identity service principal — code execution on the bound Azure resource "
                      "(via the IMDS endpoint, 169.254.169.254) wields this role with no stored secret.",
                      6, "high")
                t.tag("managed-identity")
            if nm.upper().startswith(("MSOL_", "SYNC_")):
                t.add("Directory-sync account naming (MSOL_/Sync_) — compromise of the Entra Connect "
                      "host yields this identity and its hybrid reach.", 4, "medium")
                t.tag("sync-account")

        # ── Emit: guests ──
        for name, enabled, gid in guests:
            t = Target(name, "az-user", "azure", enabled, node_id=gid)
            t.add("Guest account in tenant (external identity)", 12, "medium")
            t.tag("guest")
            targets.append(t)

        # ── Emit: stale passwords ──
        for name, yrs, sid in stale_users:
            text, weight, sev = _stale_reason(yrs)
            t = Target(name, "az-user", "azure", True, node_id=sid)
            t.add(text, weight, sev)
            t.tag("stale-password")
            if yrs >= 5:
                t.tag("pwd-5y+")
            targets.append(t)

        # ── Emit: app/SP credential counts ──
        for name, count in app_creds.items():
            t = Target(name, "az-app", "azure", True, node_id=app_oid.get(name, ""))
            weight = 18 + min(count, 20)
            t.add(f"App/SP holds {count} credential(s) — secret theft → impersonation",
                  weight, "high" if count >= 7 else "medium")
            t.tag("app-creds")
            if count >= 10:
                t.tag(f"{count}-creds")
            targets.append(t)

        # ── Emit: dangerous Graph app-permissions ──
        high_priv_sp: dict[str, str] = {}
        for pid, perms in graph_perm_names.items():
            name = id_index.get(pid, (f"{pid[:8]}…", "az-sp"))[0]
            t = Target(str(name), "az-sp", "azure", True, node_id=pid)
            metas = sorted((( p,) + _DANGEROUS_BY_NAME[p] for p in perms), key=lambda x: -x[1])
            for perm, weight, sev, attack in metas:
                t.add(f"Service principal granted MS Graph {perm}. Attacker path → {attack}", weight, sev)
            t.tag("graph-app-permission")
            if any(m[2] == "critical" for m in metas):
                t.tag("tier-0")
            if len(metas) > 1:
                t.tag(f"{len(metas)}-graph-perms")
            _apply_context(t, pid, name)
            targets.append(t)
            high_priv_sp[pid] = f"holds MS Graph {metas[0][0]}"

        # ── Emit: privileged-role holders (expanding groups to members) ──
        role_group: dict[str, tuple[str, int, str]] = {}
        for pid, rtid in holders:
            role, weight, sev, attack = PRIVILEGED_ROLES[rtid]
            name, ttype = id_index.get(pid, (None, None))
            name = name or (f"{pid[:8]}… (unresolved)" if pid else "(unknown principal)")

            if ttype == "az-group":
                cur = role_group.get(pid)
                if not cur or weight > cur[1]:
                    role_group[pid] = (role, weight, sev)
                members = _expand_group(pid, group_members, id_index, set())
                if members:
                    group_name = name
                    for _mid, mname, mtype in members:
                        t = Target(str(mname), mtype, "azure", True, node_id=_mid)
                        t.add(f"Holds Entra role {role} (inherited via group {group_name}). "
                              f"Attacker path → {attack}", weight, sev)
                        t.tag("privileged-role")
                        t.tag("group-inherited")
                        if rtid == _GLOBAL_ADMIN:
                            t.tag("global-admin")
                        _apply_context(t, _mid, mname)
                        targets.append(t)
                    continue

            t = Target(str(name), ttype or "az-principal", "azure", True, node_id=pid)
            t.add(f"Holds Entra role {role}. Attacker path → {attack}", weight, sev)
            t.tag("privileged-role")
            if rtid == _GLOBAL_ADMIN:
                t.tag("global-admin")
            if ttype is None:
                t.tag("unresolved-id")
            _apply_context(t, pid, name)
            targets.append(t)
            if ttype == "az-sp":
                high_priv_sp.setdefault(pid, f"holds Entra role {role}")

        # ── Emit: "hidden admins" — owners of high-privilege identities ──
        def _emit_owner(oid: str, reason: str, weight: int, sev: str, tag: str) -> None:
            name, otype = id_index.get(oid, (None, None))
            t = Target(str(name or f"{oid[:8]}…"), otype or "az-principal", "azure", True, node_id=oid)
            t.add(reason, weight, sev)
            t.tag(tag)
            t.tag("hidden-admin")
            _apply_context(t, oid, name or "")
            targets.append(t)

        # Service-principal owners (direct + via owning app).
        sp_owners: dict[str, list[str]] = {}
        for link in ("lnk_serviceprincipal_owner_user", "lnk_serviceprincipal_owner_serviceprincipal"):
            for sp_o, owner in _link_pairs(conn, link, present):
                sp_owners.setdefault(sp_o, []).append(owner)
        for sp_o, owners in sp_owners.items():
            label = high_priv_sp.get(sp_o)
            if not label:
                continue
            sp_name = id_index.get(sp_o, (f"{sp_o[:8]}…", "az-sp"))[0]
            for owner in owners:
                _emit_owner(owner, f"Owns high-privilege service principal '{sp_name}' ({label}). Attacker "
                            f"path → an owner can add a new secret/certificate to that SP and authenticate "
                            f"as it, inheriting its privilege.", 30, "high", "sp-owner")

        # Application owners → escalate via the app's backing SP.
        app_appid: dict[str, str] = {}
        for app in _rows(conn, "Applications", present):
            ao = str(app.get("objectId") or "")
            ai = str(app.get("appId") or "")
            if ao and ai:
                app_appid[ao] = ai
        app_owners: dict[str, list[str]] = {}
        for link in ("lnk_application_owner_user", "lnk_application_owner_serviceprincipal"):
            for app_o, owner in _link_pairs(conn, link, present):
                app_owners.setdefault(app_o, []).append(owner)
        for app_o, owners in app_owners.items():
            sp_o = appid_to_spoid.get(app_appid.get(app_o, ""))
            label = high_priv_sp.get(sp_o) if sp_o else None
            if not label:
                continue
            app_name = id_index.get(app_o, (f"{app_o[:8]}…", "az-app"))[0]
            for owner in owners:
                _emit_owner(owner, f"Owns app '{app_name}' whose service principal {label}. Attacker path → "
                            f"an owner can add a credential to the app and authenticate as that SP, "
                            f"inheriting its privilege.", 30, "high", "app-owner")

        # Group owners → escalate if the group holds a privileged role.
        group_owners: dict[str, list[str]] = {}
        for link in ("lnk_group_owner_user", "lnk_group_owner_serviceprincipal"):
            for g_o, owner in _link_pairs(conn, link, present):
                group_owners.setdefault(g_o, []).append(owner)
        for g_o, owners in group_owners.items():
            rg = role_group.get(g_o)
            if not rg:
                continue
            role, gw, _gsev = rg
            gname = id_index.get(g_o, (f"{g_o[:8]}…", "az-group"))[0]
            for owner in owners:
                _emit_owner(owner, f"Owns group '{gname}', which is assigned the privileged Entra role "
                            f"{role}. Attacker path → a group owner can add themselves as a member and "
                            f"inherit the role.", min(gw, 34), "high", "group-owner")
    finally:
        close()
