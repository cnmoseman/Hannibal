"""CP shim for HC's ``src.osint.http_client``.

HC's real module pulls httpx / curl_cffi / user_agents to drive live probes. Two
VERBATIM vendored files import it at MODULE LOAD time — ``osint/subdomain_cat.py``
and ``webscan/secret_scan.py`` — but only ever call ``http_client.async_client(...)``
inside async network functions the report path never runs (``infer_role`` and the
redaction sweep both work without touching the network).

So this stub exists purely to satisfy the import. It has NO third-party deps. If
``async_client`` is ever actually called it raises loudly rather than silently
attempting a network call from the Command Post (which ships none of the HTTP deps).
"""
from __future__ import annotations


def async_client(*args, **kwargs):
    """Not available on the Command Post. The vendored builders never call this on
    the report render path; it is defined only so ``from src.osint import http_client``
    succeeds at import time."""
    raise RuntimeError(
        "src.osint.http_client.async_client is not available on the Command Post "
        "(report engine ships no HTTP client — the report path never issues probes)."
    )
