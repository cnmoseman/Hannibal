"""AzureHound output parser — Entra ID / Azure attack-surface triage.

AzureHound emits one JSON file whose `data` array holds entries tagged by `kind`
(AZUser, AZApp, AZServicePrincipal, AZRoleAssignment, …). We do a single
collect-then-resolve pass:

  1. index every object's id → (name, type) so principal GUIDs can be named,
     and gather app/SP credentials + guest accounts + group memberships;
  2. walk role assignments, resolve each holder GUID to a real principal, and
     emit a target per (principal, privileged-role) — expanding group holders
     to their individual members so humans inherit the role as targets.

Real AzureHound nests holders in `data.roleAssignments[].principalId` (a GUID,
no inline name), so naming requires the id index built in step 1.
"""
from __future__ import annotations

from src.parsers.common import Target, years_since_iso

_STALE_YEARS = 2.0  # password unchanged this long → flag (mirrors BloodHound)

# Entra directory roles that confer high privilege. Each entry carries the
# attacker path it opens, so the output explains what the access *means* rather
# than just naming the role. Critical = effectively Tier Zero (a path to full
# tenant control); high/medium = strong leverage that usually needs another hop.
#   roleTemplateId → (display name, weight, severity, attacker path)
# The Global Administrator role — gets its own tag so the tenant owners stand out
# from lesser privileged roles.
_GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"

PRIVILEGED_ROLES = {
    "62e90394-69f5-4237-9190-012177145e10": (
        "Global Administrator", 40, "critical",
        "full control of the tenant — reset any user's password/MFA and sign in as them, "
        "flip 'Access management for Azure resources' to seize every Azure subscription, and "
        "read or exfiltrate any mailbox, SharePoint site, or Key Vault."),
    "e8611ab8-c189-46e8-94e1-60213ab1f814": (
        "Privileged Role Administrator", 30, "high",
        "can grant any directory role to anyone — assign Global Administrator to a controlled "
        "account and take over the tenant."),
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": (
        "Privileged Authentication Administrator", 30, "high",
        "can reset credentials and MFA for ANY user, including Global Admins — reset a Global "
        "Admin's password, re-register MFA, and sign in as them."),
    "194ae4cb-b126-40b2-bd5b-6091b380977d": (
        "Security Administrator", 28, "high",
        "controls security policy — disable Conditional Access / Identity Protection to strip "
        "MFA and IP guards off Tier Zero accounts, then password-spray or replay their tokens."),
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": (
        "Application Administrator", 40, "critical",
        "Tier Zero — can add credentials to ANY app or service principal; plant a secret on a "
        "high-privilege SP (e.g. one holding Graph RoleManagement.ReadWrite.Directory), "
        "authenticate as it, and grant yourself Global Administrator."),
    "158c047a-c907-4556-b7ef-446551a6b5f7": (
        "Cloud Application Administrator", 40, "critical",
        "Tier Zero — same as Application Administrator (minus the on-prem proxy): add a secret "
        "to a high-privilege service principal, authenticate as it, and escalate to Global "
        "Administrator through its Graph app roles."),
    "3a2c62db-5318-420d-8d74-23affee5d9d5": (
        "Intune Administrator", 40, "critical",
        "Tier Zero — owns device management; push a PowerShell script or Win32 app via Intune "
        "to enrolled Windows devices (it runs as SYSTEM), land on an endpoint a privileged user "
        "signs into, and steal their Primary Refresh Token / cached credentials to impersonate them."),
    "fe930be7-5e62-47db-91af-98c3a49a38b1": (
        "User Administrator", 26, "high",
        "can reset passwords for non-admin users and create accounts — reset a service or "
        "operator account, pivot through it, and seed accounts for persistence."),
    "c4e39bd9-1100-46d3-8c65-fb160da0071f": (
        "Authentication Administrator", 26, "high",
        "can reset credentials and MFA for non-admin users — reset a target's password and MFA, "
        "then sign in as them to reach the resources and roles they hold."),
    "966707d0-3269-4727-9be2-8c3a10f19b9d": (
        "Password Administrator", 24, "medium",
        "can reset passwords for non-admin users — reset a privileged service or operator "
        "account and sign in as it."),
    "729827e3-9c14-49f7-bb1b-9608f156bbb8": (
        "Helpdesk Administrator", 24, "medium",
        "can reset passwords for non-admin users — reset a target's password for account "
        "takeover, then pivot to the resources and roles they hold."),
    # ── Federation / hybrid-identity roles → golden-SAML path to any identity ──
    "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2": (
        "Hybrid Identity Administrator", 40, "critical",
        "Tier Zero — controls federation/PHS; add or modify a federated domain with an "
        "attacker-held signing certificate, then forge a 'golden SAML' assertion for any "
        "user (incl. Global Admin), bypassing their password and MFA entirely."),
    "8329153b-31d0-4727-b945-745eb3bc5f31": (
        "Domain Name Administrator", 40, "critical",
        "Tier Zero — can create domains and set federation; point a domain at an attacker IdP "
        "certificate and mint golden-SAML tokens as any user."),
    "be2f45a1-457d-42af-a067-6ec1fa63bc45": (
        "External Identity Provider Administrator", 40, "critical",
        "Tier Zero — can add/reconfigure external SAML/WS-Fed identity providers; register a "
        "rogue IdP signing cert and forge assertions for any UPN."),
    "d29b2b05-8046-44ba-8758-1e26182fcf32": (
        "Directory Synchronization Accounts", 40, "critical",
        "Tier Zero — the Entra Connect sync identity; retains a private Graph path to reset "
        "passwords of hybrid users without touching the sync server. Steal its credential "
        "(from the AAD Connect host) and reset any hybrid privileged user."),
    "e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8": (
        "Partner Tier2 Support", 40, "critical",
        "Tier Zero and HIDDEN from the Entra portal — can reset passwords for ANY user "
        "including Global Admins and revoke their sessions; a stealth full-takeover role that "
        "survives normal admin audits."),
    # ── Strong roles: data access + service-principal-backdoor escalation ──
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": (
        "Conditional Access Administrator", 28, "high",
        "controls Conditional Access — author a policy excluding a controlled account from MFA "
        "for all apps, then sign in from anywhere with just a password."),
    "29232cdf-9323-42fd-ade2-1d097af3e4de": (
        "Exchange Administrator", 28, "high",
        "full access to every mailbox (surveillance / BEC) and a service-principal-backdoor "
        "path: add credentials to Exchange-managed app identities that hold directory write, "
        "then escalate."),
    "f28a1f50-f6e7-4571-818b-6a12f2af6b6c": (
        "SharePoint Administrator", 28, "high",
        "full access to all SharePoint/OneDrive content and a service-principal-backdoor path "
        "via SharePoint app identities."),
    "fdd7a751-b60b-444a-984c-02652fe8fa1c": (
        "Groups Administrator", 26, "high",
        "manages group membership — add a controlled account to a role-assignable group that "
        "is assigned a Tier Zero role, inheriting that role."),
    "9360feb5-f418-4baa-8175-e2a00bac4301": (
        "Directory Writers", 26, "high",
        "can write directory objects including service-principal owners — make yourself owner "
        "of a high-privilege SP, add a credential, and authenticate as it."),
}

# Microsoft Graph application (app-only) permissions that hand a service principal
# a path to tenant takeover. AzureHound emits these as AZAppRoleAssignment edges whose
# resourceId is the Microsoft Graph service principal (appId below).
# appRoleId → (permission, weight, severity, what it lets the holder do)
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
DANGEROUS_GRAPH_PERMS = {
    "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8": (
        "RoleManagement.ReadWrite.Directory", 40, "critical",
        "assign any directory role — grant Global Administrator to a controlled principal."),
    "06b708a9-e830-4db3-a914-8e69da51d44f": (
        "AppRoleAssignment.ReadWrite.All", 40, "critical",
        "grant any app-only permission to itself — self-assign RoleManagement.ReadWrite.Directory, "
        "then grant Global Administrator."),
    "1bfefb4e-e0b5-418b-a88f-73c46d2cc8e9": (
        "Application.ReadWrite.All", 40, "critical",
        "add credentials to ANY app/service principal — plant a secret on a higher-privileged "
        "SP and authenticate as it."),
    "50483e42-d915-4231-9639-7fdb7fd190e5": (
        "UserAuthenticationMethod.ReadWrite.All", 40, "critical",
        "add a Temporary Access Pass or auth method to any user — issue a TAP for a Global Admin "
        "and sign in as them with no password or MFA."),
    "c5366453-9fb0-48a5-a156-24f0c49a4b84": (
        "Directory.ReadWrite.All", 38, "critical",
        "near-omnipotent directory write — add owners/credentials to privileged SPs or alter "
        "role-assignable groups to escalate."),
    "854d9ab1-6657-4ec8-be45-823027bcd009": (
        "PrivilegedAccess.ReadWrite.AzureAD", 38, "critical",
        "control PIM assignments — create an active Global Admin assignment with no approval."),
    "01c0a623-fc9b-48e9-b794-0756f8e8f067": (
        "Policy.ReadWrite.ConditionalAccess", 28, "high",
        "rewrite Conditional Access — exclude a controlled account from MFA before a credential attack."),
    "204e0828-b5ca-4ad8-b9f3-f32a958e7cc4": (
        "User.ReadWrite.All", 26, "high",
        "create users and reset non-admin passwords — take over high-value standard accounts en masse."),
    "62a82d76-70ea-41e2-9197-370581804d09": (
        "Group.ReadWrite.All", 26, "high",
        "manage any group's membership — add a controlled account to a group assigned a Tier Zero role."),
    "e2a3a72e-5f79-4c64-b1b1-878b674786c9": (
        "Mail.ReadWrite", 26, "high",
        "read/write every mailbox — harvest password-reset and MFA emails, inject forwarding rules (BEC)."),
}

_KIND_TYPE = {
    "AZUSER": "az-user", "AZSERVICEPRINCIPAL": "az-sp", "AZGROUP": "az-group",
    "AZDEVICE": "az-device", "AZAPP": "az-app",
}

_ODATA_TYPE = {
    "user": "az-user", "group": "az-group",
    "serviceprincipal": "az-sp", "device": "az-device",
}


def is_azurehound(parsed) -> bool:
    """True when entries carry AzureHound-style `kind` values prefixed AZ."""
    rows = parsed.get("data") if isinstance(parsed, dict) else parsed
    if not isinstance(rows, list):
        return False
    for row in rows[:25]:
        if isinstance(row, dict) and str(row.get("kind", "")).upper().startswith("AZ"):
            return True
    return False


def _entries(parsed) -> list:
    rows = parsed.get("data") if isinstance(parsed, dict) else parsed
    return rows if isinstance(rows, list) else []


def _data(row: dict) -> dict:
    d = row.get("data")
    return d if isinstance(d, dict) else row


def _assignments(data: dict) -> list[dict]:
    """Normalize to a list of {principalId, roleDefinitionId} dicts.

    New AzureHound nests holders under `roleAssignments`; older/synthetic shapes
    carry the fields at the top level. Support both.
    """
    ra = data.get("roleAssignments")
    if isinstance(ra, list) and ra:
        out = []
        for a in ra:
            if isinstance(a, dict):
                out.append({
                    "principalId": a.get("principalId"),
                    "principalDisplayName": a.get("principalDisplayName"),
                    "roleDefinitionId": a.get("roleDefinitionId") or data.get("roleDefinitionId"),
                })
        return out
    return [{
        "principalId": data.get("principalId"),
        "principalDisplayName": data.get("principalDisplayName"),
        "roleDefinitionId": data.get("roleDefinitionId") or data.get("roleTemplateId"),
    }]


def _stale_reason(years: float) -> tuple[str, int, str]:
    """Weight/severity for a stale password, escalating with age."""
    if years >= 5:
        return (f"Stale password — last changed ~{years:.0f}y ago (likely weak/breached)", 16, "medium")
    if years >= 3:
        return (f"Stale password — last changed ~{years:.0f}y ago", 12, "low")
    return (f"Stale password — last changed ~{years:.0f}y ago", 10, "low")


def _expand_group(
    gid: str,
    group_members: dict[str, list[dict]],
    id_index: dict[str, tuple[str, str]],
    visited: set[str],
) -> list[tuple[str, str, str]]:
    """Return (id, name, type) for every non-group member reachable from gid."""
    if gid in visited:
        return []
    visited.add(gid)
    result: list[tuple[str, str, str]] = []
    for m in group_members.get(gid, []):
        if m["type"] == "az-group":
            result.extend(_expand_group(m["id"], group_members, id_index, visited))
        else:
            idx_name, idx_type = id_index.get(m["id"], (None, None))
            result.append((m["id"], idx_name or m["name"], idx_type or m["type"]))
    return result


def parse_azurehound(parsed, targets: list[Target], stats: dict) -> None:
    id_index: dict[str, tuple[str, str]] = {}     # objectId → (name, target-type)
    app_creds: dict[str, int] = {}                # app/SP display name → max credential count
    group_members: dict[str, list[dict]] = {}     # groupId → [{id, name, type}]
    guests: list[tuple[str, bool, str]] = []       # (name, enabled, objectId)
    stale_users: list[tuple[str, float, str]] = []  # (name, password-age-years, objectId)
    app_oid: dict[str, str] = {}                   # app/SP display name → objectId
    holders: list[tuple[str, str | None, str]] = []  # (principalId, inline_name, roleDefId)
    sp_type: dict[str, str] = {}                  # SP objectId → servicePrincipalType
    appid_name: dict[str, str] = {}               # app/SP appId → display name
    graph_sp_oids: set[str] = set()               # Microsoft Graph SP object id(s) in this tenant
    raw_app_grants: list[dict] = []               # AZAppRoleAssignment rows (graph-filtered later)
    sp_owner_edges: list[tuple[str, list]] = []   # (servicePrincipalId, owner entries)
    app_owner_edges: list[tuple[str, list]] = []  # (appId, owner entries)
    group_owner_edges: list[tuple[str, list]] = []  # (groupId, owner entries)
    appid_to_spoid: dict[str, str] = {}           # app appId → its service-principal objectId
    fed_cred_apps: list[tuple[str, list]] = []    # (appId, fics)
    user_enabled: dict[str, bool] = {}            # user objectId → accountEnabled
    user_isguest: dict[str, bool] = {}            # user objectId → is guest

    for row in _entries(parsed):
        if not isinstance(row, dict):
            continue
        kind = str(row.get("kind", "")).upper()
        data = _data(row)
        stats[kind] = stats.get(kind, 0) + 1

        oid = str(data.get("id") or "").strip()
        if kind == "AZUSER":
            name = data.get("userPrincipalName") or data.get("displayName") or oid
            if oid:
                id_index[oid] = (str(name), "az-user")
            enabled = bool(data.get("accountEnabled", True))
            is_guest = str(data.get("userType", "")).lower() == "guest"
            if oid:
                user_enabled[oid] = enabled
                user_isguest[oid] = is_guest
            if is_guest:
                guests.append((str(name), enabled, oid))
            # Stale password — enabled accounts only (disabled can't authenticate).
            if enabled:
                yrs = years_since_iso(data.get("lastPasswordChangeDateTime"))
                if yrs is not None and yrs >= _STALE_YEARS:
                    stale_users.append((str(name), yrs, oid))

        elif kind in ("AZSERVICEPRINCIPAL", "AZAPP"):
            name = data.get("displayName") or data.get("appDisplayName") or oid or "?"
            if oid:
                id_index[oid] = (str(name), _KIND_TYPE[kind])
            appid = str(data.get("appId") or "").strip()
            if appid:
                appid_name[appid] = str(name)
            if oid:
                app_oid[str(name)] = oid
            if kind == "AZSERVICEPRINCIPAL":
                if oid:
                    sp_type[oid] = str(data.get("servicePrincipalType") or "")
                if appid and oid:
                    appid_to_spoid[appid] = oid
                if appid.lower() == GRAPH_APP_ID and oid:
                    graph_sp_oids.add(oid)
            n = len(data.get("passwordCredentials") or []) + len(data.get("keyCredentials") or [])
            if n:
                app_creds[str(name)] = max(app_creds.get(str(name), 0), n)

        elif kind == "AZAPPROLEASSIGNMENT":
            raw_app_grants.append({
                "resourceId": str(data.get("resourceId") or ""),
                "appRoleId": str(data.get("appRoleId") or ""),
                "principalId": str(data.get("principalId") or ""),
                "principalType": str(data.get("principalType") or ""),
                "principalDisplayName": data.get("principalDisplayName"),
            })

        elif kind == "AZSERVICEPRINCIPALOWNER":
            spid = str(data.get("servicePrincipalId") or "").strip()
            if spid and isinstance(data.get("owners"), list):
                sp_owner_edges.append((spid, data["owners"]))

        elif kind == "AZAPPOWNER":
            aid = str(data.get("appId") or "").strip()
            if aid and isinstance(data.get("owners"), list):
                app_owner_edges.append((aid, data["owners"]))

        elif kind == "AZGROUPOWNER":
            gid = str(data.get("groupId") or "").strip()
            if gid and isinstance(data.get("owners"), list):
                group_owner_edges.append((gid, data["owners"]))

        elif kind == "AZFEDERATEDIDENTITYCREDENTIAL":
            fa = str(data.get("appId") or "").strip()
            if fa and isinstance(data.get("fics"), list):
                fed_cred_apps.append((fa, data["fics"]))

        elif kind in ("AZGROUP", "AZDEVICE"):
            name = data.get("displayName") or data.get("name") or oid
            if oid:
                id_index[oid] = (str(name), _KIND_TYPE[kind])

        elif kind == "AZGROUPMEMBER":
            gid = str(data.get("groupId") or "").strip()
            if gid:
                mlist: list[dict] = []
                for entry in (data.get("members") or []):
                    if not isinstance(entry, dict):
                        continue
                    m = entry.get("member") or {}
                    mid = str(m.get("id") or "").strip()
                    if not mid:
                        continue
                    mname = str(m.get("displayName") or mid)
                    raw_otype = str(m.get("@odata.type") or "").lower()
                    graph_type = raw_otype.replace("#microsoft.graph.", "")
                    mtype = _ODATA_TYPE.get(graph_type, "az-principal")
                    mlist.append({"id": mid, "name": mname, "type": mtype})
                if mlist:
                    group_members[gid] = mlist

        elif kind in ("AZROLEASSIGNMENT", "AZROLEELIGIBILITY"):
            for a in _assignments(data):
                rid = str(a.get("roleDefinitionId") or "").lower().split("/")[-1]
                if rid in PRIVILEGED_ROLES:
                    holders.append((str(a.get("principalId") or ""), a.get("principalDisplayName"), rid))

    # ── Emit targets ──────────────────────────────────────────────────────────
    for name, enabled, gid in guests:
        t = Target(name, "az-user", "azure", enabled, node_id=gid)
        t.add("Guest account in tenant (external identity)", 12, "medium")
        t.tag("guest")
        targets.append(t)

    # Stale passwords. Emitted as their own az-user targets; _merge() folds these
    # reasons onto the same user when they're also a role-holder/group member.
    for name, yrs, sid in stale_users:
        text, weight, sev = _stale_reason(yrs)
        t = Target(name, "az-user", "azure", True, node_id=sid)
        t.add(text, weight, sev)
        t.tag("stale-password")
        if yrs >= 5:
            t.tag("pwd-5y+")
        targets.append(t)

    for name, count in app_creds.items():
        t = Target(name, "az-app", "azure", True, node_id=app_oid.get(name, ""))
        weight = 18 + min(count, 20)  # scale with credential count (1→19 … 20+→38)
        t.add(f"App/SP holds {count} credential(s) — secret theft → impersonation",
              weight, "high" if count >= 7 else "medium")
        t.tag("app-creds")
        if count >= 10:
            t.tag(f"{count}-creds")
        targets.append(t)

    # Per-principal context that sharpens a role/permission observation.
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

    # ── Dangerous MS Graph application permissions on service principals ────────
    # An app-only Graph permission like RoleManagement.ReadWrite.Directory turns a
    # service principal into a tenant-takeover primitive. high_priv_sp tracks SPs
    # worth escalating *to* (used by the ownership check below).
    graph_grants: dict[str, list[str]] = {}
    grant_names: dict[str, str] = {}
    for g in raw_app_grants:
        if (g["resourceId"] in graph_sp_oids and g["appRoleId"] in DANGEROUS_GRAPH_PERMS
                and g["principalType"].lower() == "serviceprincipal" and g["principalId"]):
            graph_grants.setdefault(g["principalId"], [])
            if g["appRoleId"] not in graph_grants[g["principalId"]]:
                graph_grants[g["principalId"]].append(g["appRoleId"])
            if g["principalDisplayName"]:
                grant_names[g["principalId"]] = str(g["principalDisplayName"])

    high_priv_sp: dict[str, str] = {}   # SP objectId → short label, for ownership escalation
    for pid, role_ids in graph_grants.items():
        name = grant_names.get(pid) or id_index.get(pid, (None, None))[0] or f"{pid[:8]}…"
        t = Target(str(name), "az-sp", "azure", True, node_id=pid)
        perms = sorted((DANGEROUS_GRAPH_PERMS[r] for r in role_ids), key=lambda x: -x[1])
        for perm, weight, sev, attack in perms:
            t.add(f"Service principal granted MS Graph {perm}. Attacker path → {attack}", weight, sev)
        t.tag("graph-app-permission")
        if any(p[2] == "critical" for p in perms):
            t.tag("tier-0")
        if len(perms) > 1:
            t.tag(f"{len(perms)}-graph-perms")
        _apply_context(t, pid, name)
        targets.append(t)
        high_priv_sp[pid] = f"holds MS Graph {perms[0][0]}"

    # ── Privileged-role holders (expanding groups to members) ──────────────────
    role_group: dict[str, tuple[str, int, str]] = {}   # groupId → strongest (role, weight, sev)
    for pid, inline_name, rid in holders:
        role, weight, sev, attack = PRIVILEGED_ROLES[rid]
        name, ttype = id_index.get(pid, (None, None))
        name = inline_name or name or (f"{pid[:8]}… (unresolved)" if pid else "(unknown principal)")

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
                    if rid == _GLOBAL_ADMIN:
                        t.tag("global-admin")
                    _apply_context(t, _mid, mname)
                    targets.append(t)
                continue  # members emitted; don't also emit the group

        t = Target(str(name), ttype or "az-principal", "azure", True, node_id=pid)
        t.add(f"Holds Entra role {role}. Attacker path → {attack}", weight, sev)
        t.tag("privileged-role")
        if rid == _GLOBAL_ADMIN:
            t.tag("global-admin")
        if ttype is None and not inline_name:
            t.tag("unresolved-id")
        _apply_context(t, pid, name)
        targets.append(t)
        if ttype == "az-sp":
            high_priv_sp.setdefault(pid, f"holds Entra role {role}")

    # ── "Hidden admins" — principals that can ESCALATE to a high-privilege identity
    # they own/control, even though they don't hold the role themselves. ───────────
    def _emit_owner(entry: dict, reason: str, weight: int, sev: str, tagname: str) -> None:
        o = (entry.get("owner") if isinstance(entry, dict) else None) or {}
        o_id = str(o.get("id") or "").strip()
        o_name = o.get("displayName") or o_id
        if not o_name:
            return
        o_type = _ODATA_TYPE.get(
            str(o.get("@odata.type") or "").lower().replace("#microsoft.graph.", ""), "az-principal")
        t = Target(str(o_name), o_type, "azure", True, node_id=o_id)
        t.add(reason, weight, sev)
        t.tag(tagname)
        t.tag("hidden-admin")
        _apply_context(t, o_id, o_name)
        targets.append(t)

    # Owners of a high-privilege service principal — can add a credential to it.
    for sp_oid, owners in sp_owner_edges:
        label = high_priv_sp.get(sp_oid)
        if not label:
            continue
        sp_name = id_index.get(sp_oid, (None, None))[0] or grant_names.get(sp_oid) or f"{sp_oid[:8]}…"
        for entry in owners:
            _emit_owner(entry, f"Owns high-privilege service principal '{sp_name}' ({label}). Attacker "
                        f"path → an owner can add a new secret/certificate to that SP and authenticate "
                        f"as it, inheriting its privilege.", 30, "high", "sp-owner")

    # Owners of an APP whose backing service principal is high-privilege.
    for aid, owners in app_owner_edges:
        sp_oid = appid_to_spoid.get(aid)
        label = high_priv_sp.get(sp_oid) if sp_oid else None
        if not label:
            continue
        app_name = appid_name.get(aid) or aid
        for entry in owners:
            _emit_owner(entry, f"Owns app '{app_name}' whose service principal {label}. Attacker path → "
                        f"an owner can add a credential to the app and authenticate as that SP, "
                        f"inheriting its privilege.", 30, "high", "app-owner")

    # Owners of a GROUP that holds a privileged role — can add themselves as a member.
    for gid, owners in group_owner_edges:
        rg = role_group.get(gid)
        if not rg:
            continue
        role, gw, gsev = rg
        gname = id_index.get(gid, (None, None))[0] or f"{gid[:8]}…"
        for entry in owners:
            _emit_owner(entry, f"Owns group '{gname}', which is assigned the privileged Entra role "
                        f"{role}. Attacker path → a group owner can add themselves as a member and "
                        f"inherit the role.", min(gw, 34), "high", "group-owner")

    # ── External federated identity credentials (passwordless persistence) ─────
    # Internal AzureADTokenExchange (login.microsoftonline.com) issuers are benign
    # managed-identity federation; only EXTERNAL issuers (GitHub, AWS, etc.) are an
    # attacker-usable token-minting trust.
    for appid, fics in fed_cred_apps:
        ext_issuers: list[str] = []
        for f in fics:
            fic = (f.get("fic") if isinstance(f, dict) else None) or {}
            iss = str(fic.get("issuer") or "")
            if iss and "login.microsoftonline.com" not in iss:
                ext_issuers.append(iss)
        if not ext_issuers:
            continue
        aname = appid_name.get(appid) or appid
        shown = ", ".join(sorted(set(ext_issuers))[:3])
        t = Target(str(aname), "az-app", "azure", True, node_id=app_oid.get(str(aname), appid))
        t.add(f"App trusts {len(ext_issuers)} EXTERNAL federated identity credential(s) (issuer: "
              f"{shown}). Attacker path → anyone who controls that issuer can mint a token as this "
              f"app's service principal — passwordless persistence with nothing to rotate or expire.",
              24, "high")
        t.tag("federated-cred")
        targets.append(t)
