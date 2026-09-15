"""Hannibal Command Post — vendored HC report engine.

PROVENANCE
    Source repo:   Hannibal (HC), branch `dev`
    Source commit: a36e54d0f938c471eeb6e93434ac0b6731ddc145
    Vendored on:   2026-09-15

The files under ``report_engine/src/`` are BYTE-EXACT copies of Hannibal's own
report renderers, laid out so their original ``from src... import ...`` lines
keep working UNCHANGED. Do NOT edit or reformat them by hand — resync is a plain
file copy from the HC tree:

    cp HC/src/api/routes/report_common.py  report_engine/src/api/routes/report_common.py
    cp HC/src/api/routes/report_full.py    report_engine/src/api/routes/report_full.py
    cp HC/src/api/routes/exec_report.py    report_engine/src/api/routes/exec_report.py
    cp HC/src/secrets_scan.py              report_engine/src/secrets_scan.py
    cp HC/src/severity.py                  report_engine/src/severity.py
    cp HC/src/osint/subdomain_cat.py       report_engine/src/osint/subdomain_cat.py

After a resync, bump the source commit above and run the CP report tests.

The builders under ``src/`` reach for other ``src.*`` subsystems that are
HC-local (findings_store, screenshots, dns_map, active_funnel, cve_db, dorks,
methodology, scoring.persist, safeguards, database, findings_writeups). Those
are supplied here as CP-backed shims / degrade-to-empty stubs at the mirrored
``src.*`` paths (added by the FillCore step), NOT by this vendoring step.

Importing this package puts its internal directory on ``sys.path`` so that the
builders' ``import src.*`` statements resolve to ``report_engine/src/*`` and to
the shims beside them.
"""
import os as _os
import sys as _sys

# The directory that CONTAINS the internal ``src`` package. Putting it on
# sys.path makes ``import src.api.routes.report_full`` (and every ``from src...``
# in the vendored builders) resolve here.
_ENGINE_ROOT = _os.path.dirname(_os.path.abspath(__file__))
if _ENGINE_ROOT not in _sys.path:
    _sys.path.insert(0, _ENGINE_ROOT)

HC_SOURCE_COMMIT = "a36e54d0f938c471eeb6e93434ac0b6731ddc145"
