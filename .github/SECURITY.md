# Security Policy

Hannibal is an offensive-security platform. That cuts two ways: it is a tool for
**authorized** testing, and — like any security tool — a vulnerability in it could
affect the operators who run it. We take both seriously.

## Reporting a vulnerability

**Please do not open a public issue for security vulnerabilities.**

Report privately through GitHub's **[Private vulnerability reporting](https://github.com/cnmoseman/Hannibal/security/advisories/new)**
(the *Security* tab → *Report a vulnerability*). Include:

- what the issue is and where (file, endpoint, or feature),
- how to reproduce it, and
- the impact you think it has.

You'll get an acknowledgement within a few days. We'll work with you on a fix and,
if you'd like, credit you in the release notes.

## Scope

In scope: the Hannibal codebase itself — the FastAPI backend, the React UI, the
scope-gate/executor/credential-encryption safeguards, and the tool-registry loader.

Out of scope: vulnerabilities in the third-party Kali tools Hannibal invokes (report
those upstream), and any finding that requires an attacker to already control the host
Hannibal runs on.

## A note on intended use

Hannibal is for **authorized penetration testing and red-team engagements only** —
against systems you own or have explicit written permission to test. Using it to
access systems without authorization is illegal in most jurisdictions. Reports about
Hannibal being *used* for unauthorized activity are a matter for law enforcement, not
this policy.

## Supported versions

Hannibal ships from `main` with no separate maintenance branches (currently the
1.25.x line). Security fixes land on `main`; run the latest commit for the current
safeguards.
