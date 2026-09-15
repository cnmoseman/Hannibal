"""CP benign stub for HC's ``src.safeguards.artifact_store``.

Reached ONLY from ``report_full.build_report_bundle`` (the ZIP path), which CP
routes never call and whose ``screenshot_svc.SHOT_ROOT / <eng>`` guard is never a
directory on the Command Post — so ``read_bytes`` is dead code here. Provided for
import completeness.
"""
from __future__ import annotations


def read_bytes(path):
    """Unused on the CP report path (no screenshot bundle). Returns None."""
    return None
