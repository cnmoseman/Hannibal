---
name: adwshound
description: Use this skill whenever a task involves collecting Active Directory data for BloodHound from Linux/Kali without a Windows agent, enumerating AD over ADWS (AD Web Services) instead of LDAP, stealthier SharpHound-style collection, or any use of ADWSHound. Trigger on phrases like "collect BloodHound data from Kali", "enumerate AD without SharpHound", "ADWS collection", "map AD attack paths from Linux", "gather domain users/groups/ACLs", "stealthy BloodHound collector", or any mention of ADWSHound directly. Produces BloodHound CE v6 JSON that drops into Hannibal's Parser tab. Authenticated + active — requires domain credentials and is gated behind engagement authorization.
---

# ADWSHound

## What It Is

ADWSHound is a BloodHound data collector that enumerates on-prem Active Directory over **ADWS** (Active Directory Web Services, TCP/9389, SOAP/WS-Enumeration) instead of LDAP. That makes it a stealthier, **Linux/Kali-native** alternative to SharpHound — no Windows host or .NET agent needed. It collects users, groups, computers, OUs, containers, GPOs, domain trusts, ADCS certificate data, and ACLs (with DCSync detection).

**Check installed:** it is NOT an apt/PATH tool. Install from upstream and run `python3 adwshound.py` from the cloned directory.
**Authenticated + active** — needs valid domain credentials and contacts the Domain Controller. Auth methods: password, NTLM hash (pass-the-hash), or Kerberos.

---

## How It Works

1. **Authenticate** to the target domain (password / NT hash / Kerberos) against the DC's ADWS endpoint.
2. **Enumerate** AD objects and relationships over ADWS SOAP calls (quieter than a full LDAP sweep).
3. **Package** the results as a BloodHound Community Edition **v6** JSON set, zipped (`meta.version = 6`), one JSON per object type with the full relationship set.

---

## Agent Integration — Hannibal

- **Invoke:** `python3 adwshound.py -d {domain} -u {user} -p {password} --dc {dc_ip}` (or `-H {nt_hash}` for pass-the-hash, or `-k` for Kerberos). Run from the cloned repo directory.
- **Gating:** authenticated + active AD collection — keep it behind engagement authorization and the rules of engagement. This is post-auth, NOT passive OSINT; it will show up in DC logs.
- **Output → Parser:** the ZIP imports straight into Hannibal's Parser tab (BloodHound source) or BloodHound CE. **Verify once on the VM** that the Parser accepts BloodHound schema **v6** (not pinned to v4/v5) before relying on it.
- **Chain to:** BloodHound attack-path queries (e.g. shortest path to Domain Admin), and cross-reference the parsed graph against harvested credentials.
- **Nothing-found vs failure:** an empty object set with valid auth = legitimately sparse. Auth/Kerberos/connection errors = failure — fix creds/DC reachability, don't treat as "no data".

## Install (from upstream — do NOT vendor)

The repo has **no license**, so it is installed and invoked as an external tool, never copied into Hannibal:

```
git clone https://github.com/JosuPalacios99/ADWSHound && cd ADWSHound
pip install -r requirements.txt   # impacket>=0.11, pycryptodomex, pyasn1, dnspython, pyzipper
python3 adwshound.py -d corp.local -u svc_user -p 'Passw0rd!' --dc 10.0.0.10
```

Pin to a known commit — it is a small, young solo project; re-verify its output schema after updates.

## Caveats

- **No license** on the repo → install-from-upstream only; do not bundle its source.
- **Domain creds required** — this is post-compromise/insider collection, not external recon.
- **ADWS reachability:** TCP/9389 to the DC must be reachable from the run host.
- **Schema drift:** confirm BloodHound v6 compatibility with the Parser; young project may change output.
- **Standard pentest tooling** (equivalent to SharpHound) — fine under the platform's authorized-engagement model, same posture as the existing BloodHound/AzureHound flow.
