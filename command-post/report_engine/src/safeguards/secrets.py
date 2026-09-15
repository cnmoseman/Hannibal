"""CP benign stub for HC's ``src.safeguards.secrets``.

Only ``SecretsError`` is referenced (``except secrets.SecretsError``) and only in
``report_full.build_report_bundle``'s dead-on-CP screenshot loop. Provided for
import completeness.
"""
from __future__ import annotations


class SecretsError(Exception):
    """Vault-locked / secrets-unavailable signal (never raised on the CP report path)."""
