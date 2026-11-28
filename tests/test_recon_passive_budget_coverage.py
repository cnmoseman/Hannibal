"""Every outbound request the passive sweep makes is counted against the recon run's passive
API budget (src.recon.caps, cap 'api_calls'). Keyed APIs are counted by audit_exec.record_api_call;
keyless lookups (DoH, crt.sh, RDAP, ARIN, SEC, …) by audit_exec.count_call. This guards against a
new call site slipping past the budget."""
import pathlib
import re

import pytest

from src.osint import audit_exec

_ROOT = pathlib.Path(__file__).resolve().parent.parent / "src" / "osint"
_SWEEP_FILES = sorted((_ROOT / "passive").glob("*.py")) + [_ROOT / "people.py"]
_CALL = re.compile(r"await [A-Za-z_][A-Za-z0-9_]*\.(get|post|put|request|head|stream)\(")
_COUNTED = ("audit_exec.count_call(", "audit_exec.record_api_call(")


def test_every_outbound_request_in_the_passive_sweep_is_counted():
    uncounted = []
    for path in _SWEEP_FILES:
        lines = path.read_text().split("\n")
        for i, line in enumerate(lines):
            if not _CALL.search(line):
                continue
            # The count must come shortly before this request, with no other request in between,
            # so one counted request cannot vouch for a neighbouring uncounted one.
            counted = False
            for back in range(i - 1, max(-1, i - 4), -1):
                if any(c in lines[back] for c in _COUNTED):
                    counted = True
                    break
                if _CALL.search(lines[back]):
                    break
            if not counted:
                uncounted.append(f"{path.relative_to(_ROOT.parent.parent)}:{i + 1}: {line.strip()}")
    assert not uncounted, "requests not counted against the passive API budget:\n" + "\n".join(uncounted)


def test_count_call_is_a_no_op_outside_a_budgeted_phase():
    audit_exec.count_call("crt.sh")   # no observer set: nothing happens


def test_count_call_counts_and_refuses_inside_a_budgeted_phase():
    from src.recon.caps import CapExceeded, CapTracker, RunCaps

    tracker = CapTracker(caps=RunCaps.of(max_api_calls=2))
    with audit_exec.call_observer(tracker.note_api_call):
        audit_exec.count_call("crt.sh")
        audit_exec.count_call("rdap")
        with pytest.raises(CapExceeded):
            audit_exec.count_call("wayback")   # over budget: refused before the request
    assert tracker.api_calls == 2 and tracker.api_budget_hit
