"""BloodHound (SharpHound) collection parser — AD attacker-leverage triage.

We score each user/computer/group on the attacker-relevant primitives visible in
node Properties (Kerberoasting, AS-REP roasting, delegation, LAPS, EOL OS,
adminCount, stale passwords, high-value group membership, …) and explain what each
one lets an attacker do, so the output synthesizes meaning rather than just listing
what is there.

Handles both legacy SharpHound 4.x and BloodHound CE JSON: each collection file
is `{"meta": {"type": ...}, "data": [ {node}, … ]}`.
"""
from __future__ import annotations

import re

from src.parsers.common import Target, prop, years_since_epoch

AD_TYPES = {"users", "computers", "groups", "domains", "gpos", "ous", "containers",
            "certtemplates", "enterprisecas", "rootcas", "aiacas", "ntauthstores"}

# End-of-life / legacy Windows versions — substrings matched against `operatingsystem`.
EOL_OS = ("2000", "2003", "2008", " xp", "vista", "windows 7", "windows 8", "2012")

# Certificate EKU OIDs that let a cert authenticate as its subject (ADCS abuse).
_AUTH_EKUS = {
    "1.3.6.1.5.5.7.3.2",        # Client Authentication
    "1.3.6.1.4.1.311.20.2.2",   # Smart Card Logon
    "1.3.6.1.5.2.3.4",          # PKINIT Client Authentication
    "2.5.29.37.0",              # Any Purpose
}
_ANY_PURPOSE_EKU = "2.5.29.37.0"
_CERT_REQUEST_AGENT_EKU = "1.3.6.1.4.1.311.20.2.1"

# Built-in privileged groups (lowercased, sans domain) that make a node high-value.
PRIVILEGED_GROUPS = {
    "domain admins", "enterprise admins", "schema admins", "administrators",
    "account operators", "backup operators", "server operators", "print operators",
    "dnsadmins", "group policy creator owners", "cert publishers",
    "enterprise key admins", "key admins", "domain controllers",
}

_PWD_IN_DESC = re.compile(r"\b(pass(word|wd)?|pwd|cred|secret)\b\s*[:=]", re.I)
_STALE_YEARS = 2.0


def is_bloodhound(parsed) -> bool:
    if not isinstance(parsed, dict):
        return False
    meta = parsed.get("meta")
    return isinstance(meta, dict) and str(meta.get("type", "")).lower() in AD_TYPES


def _high_value(props: dict, node: dict) -> bool:
    if prop(props, "highvalue") is True:
        return True
    tags = prop(props, "system_tags", "") or node.get("system_tags", "") or ""
    return "admin_tier_0" in str(tags).lower() or "tier_zero" in str(tags).lower()


def _score_user(node: dict) -> Target | None:
    props = node.get("Properties") or {}
    name = prop(props, "name") or prop(props, "samaccountname") or node.get("ObjectIdentifier", "?")
    t = Target(str(name), "user", str(prop(props, "domain", "")), bool(prop(props, "enabled", True)),
               node_id=str(node.get("ObjectIdentifier") or ""))

    if prop(props, "unconstraineddelegation") is True:
        t.add("Unconstrained delegation (TGT capture → domain compromise)", 40, "critical")
        t.tag("unconstrained-delegation")
    if prop(props, "trustedtoauth") is True:
        t.add("Constrained delegation configured (impersonation path)", 22, "high")
        t.tag("constrained-delegation")

    spns = prop(props, "serviceprincipalnames") or []
    if prop(props, "hasspn") is True or (isinstance(spns, list) and spns):
        t.add("Kerberoastable — service account with SPN", 25, "high")
        t.tag("kerberoastable")
    if prop(props, "dontreqpreauth") is True:
        t.add("AS-REP roastable — Kerberos pre-auth not required", 25, "high")
        t.tag("asrep-roastable")
        t.tag("quick-win")          # no credentials needed to request the AS-REP
    if prop(props, "passwordnotreqd") is True:
        t.add("Password not required (passwordNotReqd) — the account may authenticate with an empty "
              "password; try it directly before any cracking.", 20, "high")
        t.tag("password-not-required")
        t.tag("quick-win")

    if prop(props, "encryptedtextpwdallowed") is True or prop(props, "reversibleencryption") is True:
        t.add("Reversible encryption enabled — AD keeps a recoverable cleartext copy of the password; "
              "a DCSync or privileged directory read recovers the plaintext.", 30, "high")
        t.tag("reversible-encryption")

    for attr in ("userpassword", "unixuserpassword", "unixpassword", "sfupassword", "msssqlpassword"):
        if prop(props, attr):
            t.add(f"Cleartext credential stored in LDAP attribute '{attr}' (frequently world-readable) "
                  f"— read it and authenticate directly, no cracking needed.", 40, "critical")
            t.tag("cleartext-cred")
            t.tag("quick-win")
            break

    sidhist = prop(props, "sidhistory") or []
    if isinstance(sidhist, list) and sidhist:
        t.add(f"SID history present ({len(sidhist)} SID) — the account silently carries those SIDs' "
              f"rights; if one maps to a privileged group it holds that access with no visible "
              f"membership.", 22, "high")
        t.tag("sid-history")

    admin = prop(props, "admincount") is True
    if admin:
        t.add("Privileged account (adminCount=1) — was/is in a protected group; prime target for "
              "spraying, Kerberoast, or lateral movement.", 15, "medium")
        t.tag("adminCount")
    if _high_value(props, node):
        t.add("Marked high-value / Tier 0", 20, "high")
        t.tag("tier-0")

    if admin and prop(props, "pwdneverexpires") is True:
        t.add("Privileged account whose password never expires — a leaked or cracked hash stays valid "
              "forever; prioritize for offline cracking.", 14, "medium")
        t.tag("pwd-never-expires")
    if admin and prop(props, "sensitive") is False:
        t.add("Privileged account NOT marked sensitive/'not for delegation' — coerce it to a host with "
              "unconstrained delegation and capture its TGT.", 12, "medium")
        t.tag("delegatable-admin")

    if prop(props, "gmsa") is True or prop(props, "msa") is True:
        t.add("(g)MSA managed service account — its auto-rotated password is readable by the principals "
              "in PrincipalsAllowedToRetrieveManagedPassword; if that set is broad, the credential is "
              "recoverable (DSInternals).", 10, "medium")
        t.tag("gmsa")

    desc = str(prop(props, "description", "") or "")
    if _PWD_IN_DESC.search(desc):
        t.add(f"Possible credentials in description: \"{desc[:80]}\"", 18, "high")

    yrs = years_since_epoch(prop(props, "pwdlastset"))
    if yrs is not None and yrs >= _STALE_YEARS:
        t.add(f"Stale password — last set ~{yrs:.0f}y ago", 10, "medium")

    if prop(props, "owned") is True:
        t.tag("owned")
    return t


def _score_computer(node: dict) -> Target | None:
    props = node.get("Properties") or {}
    name = prop(props, "name") or node.get("ObjectIdentifier", "?")
    t = Target(str(name), "computer", str(prop(props, "domain", "")), bool(prop(props, "enabled", True)),
               node_id=str(node.get("ObjectIdentifier") or ""))

    if prop(props, "unconstraineddelegation") is True:
        t.add("Unconstrained delegation (coerce + capture TGTs)", 40, "critical")
        t.tag("unconstrained-delegation")
    if prop(props, "trustedtoauth") is True:
        t.add("Constrained delegation configured", 20, "high")
        t.tag("constrained-delegation")

    os_name = str(prop(props, "operatingsystem", "") or "")
    if os_name and any(e in os_name.lower() for e in EOL_OS):
        t.add(f"End-of-life OS: {os_name}", 18, "high")
        t.tag("eol-os")

    has_laps = prop(props, "haslaps")
    if has_laps is False:
        t.add("No LAPS — local admin password may be reused across hosts", 12, "medium")

    if prop(props, "webclientrunning") is True:
        t.add("WebClient (WebDAV) service running — coercible to authenticate over HTTP, enabling NTLM "
              "relay that sidesteps SMB signing (relay to LDAP for RBCD, or to ADCS web enrollment for "
              "a machine cert → escalation).", 16, "high")
        t.tag("webdav")

    if _high_value(props, node):
        t.add("Marked high-value / Tier 0 (likely DC)", 25, "high")
        t.tag("tier-0")
    if prop(props, "owned") is True:
        t.tag("owned")
    return t


def _score_group(node: dict) -> Target | None:
    props = node.get("Properties") or {}
    name = str(prop(props, "name") or node.get("ObjectIdentifier", "?"))
    short = name.split("@")[0].lower()
    if short not in PRIVILEGED_GROUPS and not _high_value(props, node):
        return None
    t = Target(name, "group", str(prop(props, "domain", "")), True,
               node_id=str(node.get("ObjectIdentifier") or ""))
    t.add("High-value group — not a flaw in itself, but compromising any member inherits "
          "its privileges, so it is of interest and exploitable depending on context", 18, "high")
    t.tag("high-value-group")
    return t


def _score_domain(node: dict) -> Target | None:
    props = node.get("Properties") or {}
    name = str(prop(props, "name") or node.get("ObjectIdentifier", "?"))
    try:
        maq = int(prop(props, "machineaccountquota"))
    except (TypeError, ValueError):
        maq = 0
    if maq <= 0:
        return None
    t = Target(name, "domain", name, True, node_id=str(node.get("ObjectIdentifier") or ""))
    t.add(f"MachineAccountQuota = {maq} (>0) — any domain user can create {maq} computer account(s); "
          f"create one and use it for Resource-Based Constrained Delegation or Kerberos relay to take "
          f"over a privileged host.", 18, "high")
    t.tag("machineaccountquota")
    return t


def _ekus(props: dict) -> list[str]:
    e = prop(props, "effectiveekus") or prop(props, "ekus") or []
    return [str(x) for x in e] if isinstance(e, list) else []


def _score_certtemplate(node: dict) -> Target | None:
    """ADCS certificate-template misconfigurations (ESC1/2/3/9/15) detectable from
    the template's own properties — written from spec; UNTESTED on real ADCS data."""
    props = node.get("Properties") or {}
    name = str(prop(props, "name") or prop(props, "displayname") or node.get("ObjectIdentifier", "?"))
    t = Target(name, "cert-template", str(prop(props, "domain", "")), True,
               node_id=str(node.get("ObjectIdentifier") or ""))

    ekus = _ekus(props)
    auth = prop(props, "authenticationenabled") is True or any(o in _AUTH_EKUS for o in ekus)
    no_approval = prop(props, "requiresmanagerapproval") is False
    no_sig = prop(props, "authorizedsignatures") in (0, "0", None) or str(prop(props, "schemaversion")) == "1"
    ess = prop(props, "enrolleesuppliessubject") is True
    schema1 = str(prop(props, "schemaversion")) == "1"

    if ess and auth and no_approval and no_sig:
        t.add("ESC1 — enrollee supplies the subject on a client-auth template with no manager approval. "
              "Attacker path → request a cert with a Domain Admin's UPN in the SAN, then PKINIT with it "
              "to obtain that user's TGT (domain compromise).", 40, "critical")
        t.tag("ADCS-ESC1")
    if (_ANY_PURPOSE_EKU in ekus or not ekus) and no_approval:
        t.add("ESC2 — Any-Purpose (or no) EKU template with no approval. Attacker path → enroll, then "
              "use the certificate as an enrollment agent to request authentication certs on behalf of "
              "privileged users.", 26, "high")
        t.tag("ADCS-ESC2")
    if _CERT_REQUEST_AGENT_EKU in ekus and no_approval:
        t.add("ESC3 — Certificate Request Agent EKU with no approval. Attacker path → get the agent "
              "cert, then request a client-auth cert on behalf of a Domain Admin and authenticate as "
              "them.", 30, "critical")
        t.tag("ADCS-ESC3")
    if prop(props, "nosecurityextension") is True and auth:
        t.add("ESC9 — issued certs omit the SID security extension (strong-mapping bypass). Attacker "
              "path → with write over a victim's UPN, request a cert as them, revert the UPN, and "
              "authenticate (the KDC has no SID to bind).", 30, "critical")
        t.tag("ADCS-ESC9")
    if schema1 and ess and no_approval:
        t.add("ESC15 (EKUwu / CVE-2024-49019) — schema v1 template with enrollee-supplied subject. "
              "Attacker path → inject a Client-Auth or Cert-Request-Agent application policy into the "
              "CSR to override the template EKU and authenticate as an arbitrary user.", 34, "critical")
        t.tag("ADCS-ESC15")
    return t if t.reasons else None


def _score_enterpriseca(node: dict) -> Target | None:
    """ADCS CA-level misconfigurations (ESC6/8/16) — written from spec; UNTESTED on real data."""
    props = node.get("Properties") or {}
    name = str(prop(props, "name") or prop(props, "caname") or node.get("ObjectIdentifier", "?"))
    t = Target(name, "enterprise-ca", str(prop(props, "domain", "")), True,
               node_id=str(node.get("ObjectIdentifier") or ""))

    if prop(props, "isuserspecifiessanenabled") is True:
        t.add("ESC6 — EDITF_ATTRIBUTESUBJECTALTNAME2 is set: a requester can specify an arbitrary SAN "
              "on ANY template. Attacker path → request any client-auth cert with a Domain Admin UPN in "
              "the SAN and authenticate as them.", 40, "critical")
        t.tag("ADCS-ESC6")
    if prop(props, "nosecurityextension") is True:
        t.add("ESC16 — the CA omits the SID security extension for ALL issued certs (CA-wide ESC9). "
              "Attacker path → with write over a victim's UPN, request any client-auth cert and "
              "authenticate as them.", 36, "critical")
        t.tag("ADCS-ESC16")
    if prop(props, "webenrollmenthttpenabled") is True or prop(props, "httpenrollmentendpoints"):
        t.add("ESC8 — HTTP web enrollment is exposed (no channel binding). Attacker path → coerce a DC "
              "to authenticate (PetitPotam/PrinterBug), relay the NTLM to /certsrv, enroll a DC "
              "certificate, and PKINIT as the DC → DCSync.", 38, "critical")
        t.tag("ADCS-ESC8")
    return t if t.reasons else None


_SCORERS = {
    "users": _score_user, "computers": _score_computer, "groups": _score_group,
    "domains": _score_domain, "certtemplates": _score_certtemplate,
    "enterprisecas": _score_enterpriseca,
}


def parse_bloodhound(parsed: dict, targets: list[Target], stats: dict) -> None:
    """Append scored targets from one BloodHound collection file into `targets`."""
    meta = parsed.get("meta") or {}
    ctype = str(meta.get("type", "")).lower()
    nodes = parsed.get("data") or []
    stats[ctype] = stats.get(ctype, 0) + len(nodes)
    scorer = _SCORERS.get(ctype)
    if not scorer:
        return
    for node in nodes:
        if not isinstance(node, dict):
            continue
        t = scorer(node)
        if t is not None:
            targets.append(t)
