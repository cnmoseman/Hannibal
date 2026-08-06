"""Smoke tests for the file-parser package (BloodHound / AzureHound triage)."""
from __future__ import annotations

import io
import json
import zipfile

from src.parsers import analyze_uploads


def _bh(ctype: str, nodes: list[dict]) -> bytes:
    return json.dumps({"meta": {"type": ctype, "count": len(nodes)}, "data": nodes}).encode()


def test_bloodhound_kerberoastable_and_delegation_rank_high():
    users = _bh("users", [
        {"ObjectIdentifier": "S-1-1", "Properties": {
            "name": "SVC_SQL@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True,
            "hasspn": True, "serviceprincipalnames": ["MSSQL/sql01"]}},
        {"ObjectIdentifier": "S-1-2", "Properties": {
            "name": "ADMIN@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True,
            "unconstraineddelegation": True, "admincount": True}},
        {"ObjectIdentifier": "S-1-3", "Properties": {
            "name": "BOB@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True}},  # no signal
        {"ObjectIdentifier": "S-1-4", "Properties": {
            "name": "OLD@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": False,
            "dontreqpreauth": True}},  # disabled → de-ranked
    ])
    result = analyze_uploads([("corp_users.json", users)])

    assert "BloodHound" in result["sources"]
    assert result["stats"]["users"] == 4
    names = [t["name"] for t in result["targets"]]
    # BOB has no weaknesses → excluded entirely.
    assert "BOB@CORP.LOCAL" not in names
    # Unconstrained delegation (critical) outranks Kerberoastable (high).
    assert names[0] == "ADMIN@CORP.LOCAL"
    assert result["targets"][0]["severity"] == "critical"
    assert names[1] == "SVC_SQL@CORP.LOCAL"
    # Disabled AS-REP-roastable account is present but de-ranked to the bottom.
    old = next(t for t in result["targets"] if t["name"] == "OLD@CORP.LOCAL")
    assert "disabled" in old["tags"]


def test_zip_and_computer_eol_os():
    comps = _bh("computers", [
        {"ObjectIdentifier": "C-1", "Properties": {
            "name": "WS01.CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True,
            "operatingsystem": "Windows 7 Professional", "haslaps": False}},
    ])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("20240101_computers.json", comps)
    result = analyze_uploads([("export.zip", buf.getvalue())])

    assert result["target_count"] == 1
    ws = result["targets"][0]
    assert "eol-os" in ws["tags"]
    reasons = " ".join(r["text"] for r in ws["reasons"])
    assert "End-of-life OS" in reasons and "LAPS" in reasons


def test_azurehound_global_admin():
    rows = {"data": [
        {"kind": "AZRoleAssignment", "data": {
            "principalDisplayName": "alice@contoso.com",
            "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"}},
        {"kind": "AZApp", "data": {
            "displayName": "LegacyApp", "passwordCredentials": [{"keyId": "x"}]}},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])

    assert "AzureHound" in result["sources"]
    assert result["targets"][0]["name"] == "alice@contoso.com"
    assert result["targets"][0]["severity"] == "critical"


def test_azurehound_resolves_principal_id_from_roleassignments():
    """Real AzureHound nests holder GUIDs in roleAssignments[]; resolve to names."""
    uid = "11111111-1111-1111-1111-111111111111"
    rows = {"data": [
        {"kind": "AZUser", "data": {"id": uid, "userPrincipalName": "bob@contoso.com"}},
        {"kind": "AZRoleAssignment", "data": {
            "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10",
            "roleAssignments": [
                {"principalId": uid, "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"},
            ]}},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])
    top = result["targets"][0]
    assert top["name"] == "bob@contoso.com"      # resolved, not "?"
    assert top["type"] == "az-user"
    assert top["severity"] == "critical"
    assert "unresolved-id" not in top["tags"]


def test_azurehound_app_creds_deduped_and_scaled():
    """Same app as AZApp + AZServicePrincipal → one target; score scales with count."""
    rows = {"data": [
        {"kind": "AZApp", "data": {"id": "a1", "displayName": "Workflow",
                                   "passwordCredentials": [{} for _ in range(98)]}},
        {"kind": "AZServicePrincipal", "data": {"id": "s1", "displayName": "Workflow",
                                                "keyCredentials": [{}]}},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])
    apps = [t for t in result["targets"] if t["type"] == "az-app"]
    assert len(apps) == 1                         # deduped across AZApp/AZServicePrincipal
    assert apps[0]["name"] == "Workflow"
    assert apps[0]["score"] == 38                 # 18 + min(98, 20)
    assert "98-creds" in apps[0]["tags"]


def test_bloodhound_cleartext_and_reversible_and_sidhistory():
    users = _bh("users", [
        {"ObjectIdentifier": "S-2-1", "Properties": {
            "name": "LEGACY@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True,
            "userpassword": "P@ssw0rd!"}},
        {"ObjectIdentifier": "S-2-2", "Properties": {
            "name": "REV@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True,
            "encryptedtextpwdallowed": True}},
        {"ObjectIdentifier": "S-2-3", "Properties": {
            "name": "MIGR@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True,
            "sidhistory": ["S-1-5-21-x-519"]}},
    ])
    result = analyze_uploads([("users.json", users)])
    by = {t["name"]: t for t in result["targets"]}
    assert "cleartext-cred" in by["LEGACY@CORP.LOCAL"]["tags"]
    assert by["LEGACY@CORP.LOCAL"]["severity"] == "critical"
    assert "reversible-encryption" in by["REV@CORP.LOCAL"]["tags"]
    assert "sid-history" in by["MIGR@CORP.LOCAL"]["tags"]


def test_bloodhound_domain_machineaccountquota_and_webdav():
    dom = _bh("domains", [
        {"ObjectIdentifier": "S-1-5-21-D", "Properties": {
            "name": "CORP.LOCAL", "machineaccountquota": 10}},
        {"ObjectIdentifier": "S-1-5-21-E", "Properties": {
            "name": "HARDENED.LOCAL", "machineaccountquota": 0}},
    ])
    comps = _bh("computers", [
        {"ObjectIdentifier": "C-9", "Properties": {
            "name": "WS9.CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True,
            "webclientrunning": True}},
    ])
    result = analyze_uploads([("d.json", dom), ("c.json", comps)])
    names = {t["name"]: t for t in result["targets"]}
    assert "CORP.LOCAL" in names and "machineaccountquota" in names["CORP.LOCAL"]["tags"]
    assert "HARDENED.LOCAL" not in names              # MAQ=0 → not flagged
    assert "webdav" in names["WS9.CORP.LOCAL"]["tags"]


def test_bloodhound_adcs_esc1_and_esc6():
    ct = _bh("certtemplates", [
        {"ObjectIdentifier": "CT-1", "Properties": {
            "name": "VulnUser", "domain": "CORP.LOCAL",
            "enrolleesuppliessubject": True, "authenticationenabled": True,
            "requiresmanagerapproval": False, "authorizedsignatures": 0,
            "ekus": ["1.3.6.1.5.5.7.3.2"]}},
    ])
    ca = _bh("enterprisecas", [
        {"ObjectIdentifier": "CA-1", "Properties": {
            "name": "CORP-CA", "domain": "CORP.LOCAL", "isuserspecifiessanenabled": True}},
    ])
    result = analyze_uploads([("ct.json", ct), ("ca.json", ca)])
    by = {t["name"]: t for t in result["targets"]}
    assert "ADCS-ESC1" in by["VulnUser"]["tags"]
    assert by["VulnUser"]["severity"] == "critical"
    assert "ADCS-ESC6" in by["CORP-CA"]["tags"]
    assert by["CORP-CA"]["severity"] == "critical"


def test_azurehound_group_owner_is_hidden_admin():
    """Owner of a group that holds a privileged role → hidden admin, with ATT&CK + path."""
    grp = "aaaa1111-0000-0000-0000-000000000001"
    owner = "bbbb2222-0000-0000-0000-000000000002"
    member = "cccc3333-0000-0000-0000-000000000003"
    rows = {"data": [
        {"kind": "AZGroup", "data": {"id": grp, "displayName": "GA-Holders"}},
        {"kind": "AZUser", "data": {"id": owner, "userPrincipalName": "owner@contoso.com"}},
        {"kind": "AZUser", "data": {"id": member, "userPrincipalName": "member@contoso.com"}},
        {"kind": "AZGroupMember", "data": {"groupId": grp, "members": [
            {"groupId": grp, "member": {"id": member, "displayName": "member@contoso.com",
                                        "@odata.type": "#microsoft.graph.user"}}]}},
        {"kind": "AZGroupOwner", "data": {"groupId": grp, "owners": [
            {"owner": {"id": owner, "displayName": "owner@contoso.com",
                       "@odata.type": "#microsoft.graph.user"}}]}},
        {"kind": "AZRoleAssignment", "data": {
            "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10",
            "roleAssignments": [{"principalId": grp,
                                 "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"}]}},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])
    owner_t = next(t for t in result["targets"] if t["name"] == "owner@contoso.com")
    assert "group-owner" in owner_t["tags"] and "hidden-admin" in owner_t["tags"]
    assert "GA-Holders" in owner_t["reasons"][0]["text"]
    assert any("T1098" in a for a in owner_t["attack"])


def test_attack_techniques_attached():
    users = _bh("users", [
        {"ObjectIdentifier": "S-9-1", "Properties": {
            "name": "SVC@CORP.LOCAL", "domain": "CORP.LOCAL", "enabled": True, "hasspn": True}},
    ])
    result = analyze_uploads([("u.json", users)])
    svc = result["targets"][0]
    assert "kerberoastable" in svc["tags"]
    assert any(a.startswith("T1558.003") for a in svc["attack"])


def test_azurehound_dangerous_graph_permission_on_sp():
    """A service principal with RoleManagement.ReadWrite.Directory on MS Graph → critical."""
    graph_oid = "99999999-9999-9999-9999-999999999999"
    sp_oid = "44444444-4444-4444-4444-444444444444"
    rows = {"data": [
        {"kind": "AZServicePrincipal", "data": {"id": graph_oid,
            "appId": "00000003-0000-0000-c000-000000000000", "displayName": "Microsoft Graph"}},
        {"kind": "AZServicePrincipal", "data": {"id": sp_oid, "appId": "abc",
            "displayName": "EvilAutomation", "servicePrincipalType": "Application"}},
        {"kind": "AZAppRoleAssignment", "data": {
            "resourceId": graph_oid, "principalId": sp_oid, "principalType": "ServicePrincipal",
            "principalDisplayName": "EvilAutomation",
            "appRoleId": "9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8"}},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])
    sp = next(t for t in result["targets"] if t["name"] == "EvilAutomation")
    assert sp["severity"] == "critical"
    assert "graph-app-permission" in sp["tags"]
    assert "RoleManagement.ReadWrite.Directory" in sp["reasons"][0]["text"]


def test_azurehound_hybrid_identity_admin_critical():
    uid = "55555555-5555-5555-5555-555555555555"
    rows = {"data": [
        {"kind": "AZUser", "data": {"id": uid, "userPrincipalName": "hia@contoso.com"}},
        {"kind": "AZRoleAssignment", "data": {
            "roleDefinitionId": "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2",
            "roleAssignments": [
                {"principalId": uid, "roleDefinitionId": "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2"}]}},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])
    t = result["targets"][0]
    assert t["severity"] == "critical"
    assert "Hybrid Identity Administrator" in t["reasons"][0]["text"]
    assert "golden" in t["reasons"][0]["text"].lower()


def test_azurehound_application_admin_is_critical_with_attack_path():
    """Application Administrator is Tier Zero → critical, and the row shows the path."""
    uid = "22222222-2222-2222-2222-222222222222"
    rows = {"data": [
        {"kind": "AZUser", "data": {"id": uid, "userPrincipalName": "appadmin@contoso.com"}},
        {"kind": "AZRoleAssignment", "data": {
            "roleDefinitionId": "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",
            "roleAssignments": [
                {"principalId": uid, "roleDefinitionId": "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"},
            ]}},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])
    t = result["targets"][0]
    assert t["name"] == "appadmin@contoso.com"
    assert t["severity"] == "critical"
    txt = t["reasons"][0]["text"]
    assert "Application Administrator" in txt
    assert "Attacker path" in txt and "service principal" in txt.lower()


def test_azurehound_intune_admin_flagged_critical():
    """Intune Administrator was previously unflagged; now Tier Zero → critical."""
    uid = "33333333-3333-3333-3333-333333333333"
    rows = {"data": [
        {"kind": "AZUser", "data": {"id": uid, "userPrincipalName": "intune@contoso.com"}},
        {"kind": "AZRoleAssignment", "data": {
            "roleDefinitionId": "3a2c62db-5318-420d-8d74-23affee5d9d5",
            "roleAssignments": [
                {"principalId": uid, "roleDefinitionId": "3a2c62db-5318-420d-8d74-23affee5d9d5"},
            ]}},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])
    t = result["targets"][0]
    assert t["name"] == "intune@contoso.com"
    assert t["severity"] == "critical"
    txt = t["reasons"][0]["text"]
    assert "Intune Administrator" in txt
    # the specific path: deploy script as SYSTEM → steal PRT/credentials
    assert "SYSTEM" in txt and "Primary Refresh Token" in txt


def test_azurehound_group_member_expansion():
    """Group holding a privileged role → members become targets, group itself is not emitted."""
    grp_id = "aaaaaaaa-0000-0000-0000-000000000001"
    usr_id  = "bbbbbbbb-0000-0000-0000-000000000002"
    rows = {"data": [
        {"kind": "AZUser",  "data": {"id": usr_id,  "userPrincipalName": "alice@contoso.com"}},
        {"kind": "AZGroup", "data": {"id": grp_id,  "displayName": "PrivAdmins"}},
        {"kind": "AZGroupMember", "data": {
            "groupId": grp_id,
            "members": [{"groupId": grp_id, "member": {
                "id": usr_id, "displayName": "alice@contoso.com",
                "@odata.type": "#microsoft.graph.user",
            }}],
        }},
        {"kind": "AZRoleAssignment", "data": {
            "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10",
            "roleAssignments": [
                {"principalId": grp_id,
                 "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"},
            ],
        }},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])
    names = [t["name"] for t in result["targets"]]
    assert "PrivAdmins" not in names           # group replaced by its members
    assert "alice@contoso.com" in names
    alice = next(t for t in result["targets"] if t["name"] == "alice@contoso.com")
    assert alice["type"] == "az-user"
    assert alice["severity"] == "critical"
    assert "group-inherited" in alice["tags"]
    assert "PrivAdmins" in alice["reasons"][0]["text"]


def test_azurehound_nested_group_expansion():
    """Groups-in-groups are recursively expanded to leaf members."""
    outer_id = "cccccccc-0000-0000-0000-000000000001"
    inner_id = "dddddddd-0000-0000-0000-000000000002"
    usr_id   = "eeeeeeee-0000-0000-0000-000000000003"
    rows = {"data": [
        {"kind": "AZUser",  "data": {"id": usr_id,  "userPrincipalName": "bob@contoso.com"}},
        {"kind": "AZGroup", "data": {"id": outer_id, "displayName": "Outer"}},
        {"kind": "AZGroup", "data": {"id": inner_id, "displayName": "Inner"}},
        {"kind": "AZGroupMember", "data": {
            "groupId": outer_id,
            "members": [{"groupId": outer_id, "member": {
                "id": inner_id, "displayName": "Inner",
                "@odata.type": "#microsoft.graph.group",
            }}],
        }},
        {"kind": "AZGroupMember", "data": {
            "groupId": inner_id,
            "members": [{"groupId": inner_id, "member": {
                "id": usr_id, "displayName": "bob@contoso.com",
                "@odata.type": "#microsoft.graph.user",
            }}],
        }},
        {"kind": "AZRoleAssignment", "data": {
            "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10",
            "roleAssignments": [
                {"principalId": outer_id,
                 "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"},
            ],
        }},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])
    names = [t["name"] for t in result["targets"]]
    assert "bob@contoso.com" in names
    assert "Outer" not in names
    assert "Inner" not in names
    bob = next(t for t in result["targets"] if t["name"] == "bob@contoso.com")
    assert "group-inherited" in bob["tags"]


def test_azurehound_stale_password_flagged_and_stacks_on_role_holder():
    """Old lastPasswordChangeDateTime flags a user; if they hold a role it stacks."""
    from datetime import datetime, timedelta, timezone

    old = (datetime.now(timezone.utc) - timedelta(days=365 * 6)).strftime("%Y-%m-%dT%H:%M:%SZ")
    recent = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ga_id = "11111111-1111-1111-1111-111111111111"
    rows = {"data": [
        # Privileged user with a 6-year-old password → stale reason stacks on GA.
        {"kind": "AZUser", "data": {"id": ga_id, "userPrincipalName": "admin@contoso.com",
                                    "accountEnabled": True, "lastPasswordChangeDateTime": old}},
        # Ordinary enabled user, also stale → standalone low/medium target.
        {"kind": "AZUser", "data": {"id": "u2", "userPrincipalName": "stale@contoso.com",
                                    "accountEnabled": True, "lastPasswordChangeDateTime": old}},
        # Fresh password → not flagged at all.
        {"kind": "AZUser", "data": {"id": "u3", "userPrincipalName": "fresh@contoso.com",
                                    "accountEnabled": True, "lastPasswordChangeDateTime": recent}},
        # Disabled + stale → excluded (can't authenticate).
        {"kind": "AZUser", "data": {"id": "u4", "userPrincipalName": "old-disabled@contoso.com",
                                    "accountEnabled": False, "lastPasswordChangeDateTime": old}},
        {"kind": "AZRoleAssignment", "data": {
            "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10",
            "roleAssignments": [
                {"principalId": ga_id, "roleDefinitionId": "62e90394-69f5-4237-9190-012177145e10"},
            ]}},
    ]}
    result = analyze_uploads([("azure.json", json.dumps(rows).encode())])
    by = {t["name"]: t for t in result["targets"]}

    assert "fresh@contoso.com" not in by              # recent password → no signal
    assert "old-disabled@contoso.com" not in by       # disabled → excluded

    assert "stale@contoso.com" in by                  # ordinary stale user surfaces
    assert "stale-password" in by["stale@contoso.com"]["tags"]

    admin = by["admin@contoso.com"]                   # GA reason + stale reason merged
    texts = " ".join(r["text"] for r in admin["reasons"])
    assert "Global Administrator" in texts and "Stale password" in texts
    assert "stale-password" in admin["tags"]
    assert admin["score"] == 56                        # 40 (GA) + 16 (>=5y stale)


async def test_breach_correlation_escalates_matched_account(monkeypatch):
    """With a (mocked) Dehashed key, a leaked plaintext password escalates the account."""
    rows = {"data": [
        {"kind": "AZUser", "data": {"id": "u1", "userPrincipalName": "alice@contoso.com"}},
        {"kind": "AZRoleAssignment", "data": {
            "roleDefinitionId": "fe930be7-5e62-47db-91af-98c3a49a38b1",  # User Admin (high)
            "roleAssignments": [{"principalId": "u1",
                                 "roleDefinitionId": "fe930be7-5e62-47db-91af-98c3a49a38b1"}]}},
    ]}
    result = analyze_uploads([("a.json", json.dumps(rows).encode())])

    async def fake_domain(domain, max_pages=5):
        return {"entries": [{"email": "alice@contoso.com", "password": "Summer2024!",
                             "database_name": "LinkedIn"}], "total": 1, "configured": True, "error": None}
    monkeypatch.setattr("src.osint.breach.dehashed_domain_entries", fake_domain)

    from src.parsers.breach_match import correlate_breaches
    summary = await correlate_breaches(result)
    assert summary["matched"] == 1 and summary["plaintext"] == 1
    alice = next(t for t in result["targets"] if t["name"] == "alice@contoso.com")
    assert "breach-plaintext" in alice["tags"]
    assert alice["severity"] == "critical"            # User Admin (26) + breach plaintext (40)
    assert any("breach" in r["text"].lower() for r in alice["reasons"])
    assert any("T1110.004" in a for a in alice["attack"])


def test_unrecognized_file_warns():
    result = analyze_uploads([("notes.json", b'{"hello": "world"}')])
    assert result["target_count"] == 0
    assert any("unrecognized" in w for w in result["warnings"])


def _roadrecon_db_bytes() -> bytes:
    """Build a minimal RoadRecon-shaped SQLite DB and return its bytes."""
    import os
    import sqlite3
    import tempfile

    GA = "62e90394-69f5-4237-9190-012177145e10"          # Global Administrator template
    GROUPS_ADMIN = "fdd7a751-b60b-444a-984c-02652fe8fa1c"  # Groups Administrator
    GRAPH = "00000003-0000-0000-c000-000000000000"

    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    c = sqlite3.connect(path)
    c.executescript("""
      CREATE TABLE Users (objectId TEXT PRIMARY KEY, displayName TEXT, userPrincipalName TEXT,
        accountEnabled INT, userType TEXT, lastPasswordChangeDateTime TEXT);
      CREATE TABLE Groups (objectId TEXT PRIMARY KEY, displayName TEXT);
      CREATE TABLE ServicePrincipals (objectId TEXT PRIMARY KEY, appId TEXT, displayName TEXT,
        servicePrincipalType TEXT, appRoles TEXT, passwordCredentials TEXT, keyCredentials TEXT);
      CREATE TABLE Applications (objectId TEXT PRIMARY KEY, appId TEXT, displayName TEXT,
        passwordCredentials TEXT, keyCredentials TEXT);
      CREATE TABLE DirectoryRoles (objectId TEXT PRIMARY KEY, displayName TEXT, roleTemplateId TEXT);
      CREATE TABLE AppRoleAssignments (objectId TEXT PRIMARY KEY, id TEXT, principalId TEXT,
        principalType TEXT, resourceId TEXT);
      CREATE TABLE TenantDetails (objectId TEXT PRIMARY KEY, displayName TEXT);
      CREATE TABLE "lnk_role_member_user" ("DirectoryRole" TEXT, "User" TEXT);
      CREATE TABLE "lnk_role_member_group" ("DirectoryRole" TEXT, "Group" TEXT);
      CREATE TABLE "lnk_group_member_user" ("Group" TEXT, "User" TEXT);
      CREATE TABLE "lnk_serviceprincipal_owner_user" ("ServicePrincipal" TEXT, "User" TEXT);
    """)
    c.execute("INSERT INTO TenantDetails VALUES ('t','Contoso')")
    c.executemany("INSERT INTO Users VALUES (?,?,?,?,?,?)", [
        ("u-ga", "GA Admin", "ga@contoso.com", 1, "Member", None),
        ("u-grpmember", "Grp Member", "grpm@contoso.com", 1, "Member", None),
        ("u-owner", "SP Owner", "owner@contoso.com", 1, "Member", None),
        ("u-stale", "Stale User", "stale@contoso.com", 1, "Member", "2020-01-01T00:00:00Z"),
        ("u-guest", "Ext Guest", "guest_ext.com#EXT#@contoso.com", 1, "Guest", None),
    ])
    c.execute("INSERT INTO Groups VALUES ('g-admins','RoleAssignable Admins')")
    graph_approles = json.dumps([{"id": "ar-1", "value": "RoleManagement.ReadWrite.Directory"}])
    c.executemany("INSERT INTO ServicePrincipals VALUES (?,?,?,?,?,?,?)", [
        ("sp-graph", GRAPH, "Microsoft Graph", None, graph_approles, None, None),
        ("sp-victim", "11111111-1111-1111-1111-111111111111", "Automation SP", None, None, None, None),
        ("sp-creds", "22222222-2222-2222-2222-222222222222", "Legacy App SP", None, None,
         json.dumps([{"keyId": "k1"}, {"keyId": "k2"}]), None),
    ])
    c.execute("INSERT INTO DirectoryRoles VALUES ('dr-ga','Global Administrator',?)", (GA,))
    c.execute("INSERT INTO DirectoryRoles VALUES ('dr-grp','Groups Administrator',?)", (GROUPS_ADMIN,))
    # GA assigned to a user; Groups Admin assigned to a group (→ expand to its member).
    c.execute("INSERT INTO lnk_role_member_user VALUES ('dr-ga','u-ga')")
    c.execute("INSERT INTO lnk_role_member_group VALUES ('dr-grp','g-admins')")
    c.execute("INSERT INTO lnk_group_member_user VALUES ('g-admins','u-grpmember')")
    # Victim SP granted a dangerous Graph app-role (resolved by name via Graph SP appRoles).
    c.execute("INSERT INTO AppRoleAssignments VALUES ('ara-1','ar-1','sp-victim','ServicePrincipal','sp-graph')")
    # An owner of that high-privilege SP → hidden admin.
    c.execute("INSERT INTO lnk_serviceprincipal_owner_user VALUES ('sp-victim','u-owner')")
    c.commit()
    c.close()
    with open(path, "rb") as fh:
        data = fh.read()
    os.unlink(path)
    return data


def test_roadrecon_db_produces_unified_findings():
    """A RoadRecon .db yields the same finding categories/format as AzureHound:
    privileged roles (incl. Global Admin + group inheritance), dangerous Graph
    permissions, ownership 'hidden admin', credentials, guests, stale passwords."""
    result = analyze_uploads([("roadrecon.db", _roadrecon_db_bytes())])

    assert "RoadRecon" in result["sources"]
    assert result["target_count"] > 0
    by_name = {t["name"]: t for t in result["targets"]}

    # Same target/report shape as the other sources.
    sample = result["targets"][0]
    assert {"name", "type", "score", "severity", "tags", "reasons", "attack"} <= set(sample)

    # Direct Global Admin → global-admin tag, critical.
    ga = by_name["ga@contoso.com"]
    assert "global-admin" in ga["tags"] and "privileged-role" in ga["tags"]
    assert ga["severity"] == "critical"

    # Groups Admin assigned to a GROUP → expanded onto the member (inherited).
    grpm = by_name["grpm@contoso.com"]
    assert "group-inherited" in grpm["tags"]
    assert any("Groups Administrator" in r["text"] for r in grpm["reasons"])

    # Dangerous Graph app-permission resolved BY NAME from the tenant's appRoles.
    victim = by_name["Automation SP"]
    assert "graph-app-permission" in victim["tags"]
    assert any("RoleManagement.ReadWrite.Directory" in r["text"] for r in victim["reasons"])

    # Owner of the high-privilege SP → hidden-admin / sp-owner.
    owner = by_name["owner@contoso.com"]
    assert {"hidden-admin", "sp-owner"} <= set(owner["tags"])

    # Credentials, stale password, guest — all present.
    assert "app-creds" in by_name["Legacy App SP"]["tags"]
    assert "stale-password" in by_name["stale@contoso.com"]["tags"]
    assert any("guest" in t["tags"] for t in result["targets"])


def test_non_roadrecon_sqlite_warns():
    """A SQLite DB that isn't RoadRecon is reported, not silently parsed."""
    import os
    import sqlite3
    import tempfile
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    c = sqlite3.connect(path)
    c.execute("CREATE TABLE notes (id INTEGER, body TEXT)")
    c.commit(); c.close()
    with open(path, "rb") as fh:
        data = fh.read()
    os.unlink(path)
    result = analyze_uploads([("random.db", data)])
    assert result["target_count"] == 0
    assert any("RoadRecon" in w for w in result["warnings"])


def test_merge_collapses_same_id_under_different_names():
    """A principal that surfaces under a UPN (role holder) AND a bare displayName
    (e.g. app owner) is the same object — merge by node_id, not name, into one row
    that keeps the qualified UPN and unions both sets of reasons."""
    from src.parsers import _merge
    from src.parsers.common import Target

    oid = "11111111-2222-3333-4444-555555555555"
    holder = Target("carol@corp.com", "az-user", "azure", True, node_id=oid)
    holder.add("Holds Entra role Global Administrator.", 40, "critical")
    holder.tag("privileged-role")
    owner = Target("Carol", "az-user", "azure", True, node_id=oid)  # bare displayName
    owner.add("Owns high-privilege service principal 'X'.", 30, "high")
    owner.tag("hidden-admin")

    merged = _merge([holder, owner])
    rows = [t for t in merged if t.node_id == oid]
    assert len(rows) == 1, "the same object id must collapse into a single row"
    row = rows[0]
    assert "@" in row.name, "merged row should keep the qualified UPN, not the bare displayName"
    assert {"privileged-role", "hidden-admin"} <= set(row.tags)
    assert len(row.reasons) == 2 and row.score == 70

    # Distinct ids must NOT merge even if other fields collide.
    other = Target("carol@corp.com", "az-user", "azure", True, node_id="99999999-0000-0000-0000-000000000000")
    other.add("Holds Entra role Global Administrator.", 40, "critical")
    assert len(_merge([holder, other])) == 2


def test_redundant_ownership_deemphasized_under_direct_critical_role():
    """An account that directly holds a critical role shouldn't have its score
    inflated by app/SP ownership paths that grant no new capability — those
    collapse into one muted summary; an account WITHOUT such a role keeps them."""
    from src.parsers import _deemphasize_redundant_ownership
    from src.parsers.common import Target

    ga = Target("dave@corp.com", "az-user", "azure", True, node_id="id-ga")
    ga.add("Holds Entra role Global Administrator. Attacker path → full control.", 40, "critical")
    for i in range(3):
        ga.add(f"Owns high-privilege service principal 'SP{i}'. Attacker path → add a secret.", 30, "high")
    assert ga.score == 130
    _deemphasize_redundant_ownership(ga)
    assert ga.score == 42, "ownership weight (90) refunded, +2 summary"
    owns = [r for r in ga.reasons if r["text"].startswith("Owns ")]
    assert not owns, "verbose Owns reasons collapsed"
    assert any("adds no new capability" in r["text"] and r["severity"] == "low" for r in ga.reasons)

    # No direct critical role → ownership stays emphasized (it IS real escalation).
    owner = Target("erin@corp.com", "az-user", "azure", True, node_id="id-owner")
    owner.add("Owns high-privilege service principal 'SP'. Attacker path → add a secret.", 30, "high")
    _deemphasize_redundant_ownership(owner)
    assert owner.score == 30 and any(r["text"].startswith("Owns ") for r in owner.reasons)


def test_attack_path_pathfinding_surfaces_stepping_stones():
    """The graph pass should follow ACE/MemberOf edges to a Tier-0 node, surfacing
    a node that has NO intrinsic flags but sits on a short control path."""
    da = "S-1-5-21-9-512"
    helpdesk = "S-1-5-21-9-1001"
    alice = "S-1-5-21-9-2001"      # GenericAll → Helpdesk → AddMember → DA (2 hops), no flags
    bob = "S-1-5-21-9-2002"        # nothing
    groups = _bh("groups", [
        {"ObjectIdentifier": da, "Properties": {"name": "DOMAIN ADMINS@C.LOCAL", "highvalue": True},
         "Members": [], "Aces": [{"PrincipalSID": helpdesk, "PrincipalType": "Group", "RightName": "AddMember"}]},
        {"ObjectIdentifier": helpdesk, "Properties": {"name": "HELPDESK@C.LOCAL"},
         "Members": [], "Aces": [{"PrincipalSID": alice, "PrincipalType": "User", "RightName": "GenericAll"}]},
    ])
    users = _bh("users", [
        {"ObjectIdentifier": alice, "Properties": {"name": "ALICE@C.LOCAL", "enabled": True}, "Aces": []},
        {"ObjectIdentifier": bob, "Properties": {"name": "BOB@C.LOCAL", "enabled": True}, "Aces": []},
    ])
    result = analyze_uploads([("groups.json", groups), ("users.json", users)])
    by_name = {t["name"]: t for t in result["targets"]}

    assert result["stats"].get("attack_paths", 0) >= 2
    # Alice has no own weakness but is a 2-hop stepping stone → surfaced + explained.
    alice_t = by_name.get("ALICE@C.LOCAL")
    assert alice_t is not None and "attack-path" in alice_t["tags"]
    assert any("2 hop" in r["text"] and "DOMAIN ADMINS" in r["text"] for r in alice_t["reasons"])
    # Helpdesk is one hop (AddMember) → quick-win.
    assert "quick-win" in by_name["HELPDESK@C.LOCAL"]["tags"]
    # Bob has neither a flag nor a path → still excluded.
    assert "BOB@C.LOCAL" not in by_name
