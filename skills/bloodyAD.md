---
name: bloodyAD
description: Use this skill whenever a task involves abusing Active Directory rights/ACLs to escalate privilege against a domain — resetting another account's password, adding yourself or a user to a group (e.g. Domain Admins), writing shadow credentials / msDS-KeyCredentialLink, granting DCSync, toggling userAccountControl flags, changing object owners or ACLs, or enumerating writable objects over LDAP. Trigger on phrases like "escalate in AD", "abuse GenericWrite/WriteDACL", "add user to Domain Admins", "shadow credentials", "grant DCSync", "reset a domain user's password", "which objects can I write to", or any mention of bloodyAD. Requires valid domain credentials and talks LDAP(S) to a DC.
mitre_attack: [T1098, T1484.001, T1003.006, T1556]
---

# bloodyAD

## What It Is

bloodyAD is an **Active Directory privilege-escalation framework** that performs targeted LDAP(S) calls against a domain controller to read and, crucially, **abuse** AD rights. Where BloodHound *finds* the attack path, bloodyAD *executes* the edge: reset a password, add a group member, write shadow credentials, grant DCSync replication rights, flip UAC flags, change an object's owner or ACL. It authenticates with a password, an NT hash (pass-the-hash), Kerberos, or a certificate, and works through a SOCKS proxy for pivoted runs.

**Check installed:** `bloodyad --help` / `which bloodyad` (apt binary; pipx installs provide `bloodyAD`).
**Privilege:** no local privilege needed — your leverage is the **AD right** your principal already holds over the target object.

---

## How It Works

1. **Authenticate to the DC** — supply `--host <dc_ip> -d <domain> -u <user>` plus one of: `-p '<password>'`, `-p <LMHASH:NTHASH>` (PtH), `-k` (Kerberos), or `-c key:cert` (Schannel/PKINIT).
2. **Enumerate** — `get children`, `get object <dn>`, and especially `get writable` to discover which objects your principal can modify. This is the escalation edge.
3. **Abuse the edge** — run the matching `set`/`add`/`remove` command against the writable target (password reset, group membership, shadow creds, DCSync grant, UAC change, owner/ACL change).
4. **Convert to access** — use the result elsewhere: a reset password or new group membership → direct logon; shadow credentials → request a TGT; granted DCSync → dump secrets with impacket `secretsdump`.

**Default behavior:** every command is one explicit LDAP action. `get` is read-only; `set`/`add`/`remove` **change the directory** and must be tracked for cleanup.

---

## Agent Integration — Hannibal

- **Invoke:** one-shot CLI, perfect for the executor — each command is a single action with a clear stdout result. No long-running state.
- **Authenticated + active:** needs real domain creds and contacts the DC (LDAP 389 / LDAPS 636). This is **not** passive OSINT — gate it behind engagement authorization.
- **State-changing — track and revert:** adding a group member, resetting a password, or granting DCSync alters the live directory. Record every change (object, attribute, old/new value) so it can be undone at the end of the engagement.
- **Nothing-found vs failure:** `insufficientAccessRights` means your principal lacks the right on that object (expected during enumeration), not a tool bug. Bind failures mean bad creds, wrong `--host`, Kerberos clock skew, or LDAPS/channel-binding enforcement.
- **Auth fallbacks:** if LDAP is hardened (signing/channel binding), try `-k` (Kerberos) or `-c` (certificate/Schannel). PtH uses `-p :<NTHASH>` or `-p <LM>:<NT>`.
- **Chain from / to:** BloodHound / adwshound finds the writable edge → bloodyAD abuses it → impacket/crackmapexec/evil-winrm turns the new right into a session or secrets dump.

---

## Decision Tree — Pick Your Command

| Goal | Command |
|------|---------|
| Sanity-check auth + reachability | `get children` (optionally `--otype computer`) |
| Find what you can modify | `get writable` |
| Read one object's attributes | `get object <dn/sam>` |
| Reset a target's password | `set password <target> '<newpass>'` |
| Add a member to a group | `add groupMember '<group>' <member>` |
| Write shadow credentials (→ TGT) | `add shadowCredentials <target>` |
| Grant DCSync to a trustee | `add dcsync <trustee>` |
| Toggle a UAC flag (e.g. ASREP) | `add uac <target> -f DONT_REQ_PREAUTH` |
| Take ownership of an object | `set owner <target> <new_owner>` |
| Undo a change | the matching `remove …` command |

Global auth prefix for all of the above: `bloodyad --host <dc_ip> -d <domain> -u <user> -p '<password>' …` (the apt package's binary is lowercase `bloodyad`; a `pipx install bloodyAD` provides `bloodyAD`).

---

## Key Options

- `--host` — DC IP/hostname. `-d` — domain. `-u` — username.
- `-p` — password, **or** `LMHASH:NTHASH` for pass-the-hash.
- `-k` — Kerberos auth (needs a ccache / valid ticket; mind clock skew).
- `-c key:cert` — certificate auth (Schannel / PKINIT).
- `--dc-ip` / `--secure` — force a DC / LDAPS where needed; SOCKS-proxy compatible for pivoted runs.

---

## Output

Plain text on stdout: `get` prints attribute/value lines or DNs; `set`/`add`/`remove` print a short success line (e.g. `[+] <member> added to <group>`) or an LDAP error. Exit status is non-zero on bind/permission errors — distinguish "no right on this object" (expected) from "could not authenticate" (fix creds/host/Kerberos).

---

## Caveats

- **Changes are real and noisy.** Password resets and group changes are logged by the DC and may trip detection — only inside scope, and always reversible.
- **LDAP hardening** (signing + channel binding) can block simple LDAP binds; switch to Kerberos or certificate auth.
- Kerberos is clock-sensitive — sync time to the DC or expect `KRB_AP_ERR_SKEW`.
- Available modules/verbs evolve between versions — confirm exact command names with `bloodyAD <module> --help` on the box.
