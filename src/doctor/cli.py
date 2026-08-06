"""Headless CLI for Hannibal Doctor — the same self-check the Settings "Medicus"
panel runs, from a terminal or CI.

    hannibal-doctor              # all groups, human-readable
    hannibal-doctor --only tools # just the tool-presence group
    hannibal-doctor --json       # machine-readable full report

Exits 0 when nothing FAILs, 1 when any check FAILs (WARN/SKIP never fail the run,
so a headless host missing optional GUI tools still passes). The default 'fast'
profile is offline and read-only — no subprocess or network work.
"""
from __future__ import annotations

import argparse
import sys
from typing import Sequence

from src.doctor import run_diagnostics
from src.doctor.model import DoctorReport, Status

# Monochrome status glyphs (no colour — output may be piped/logged).
_GLYPH = {Status.ok: "✓", Status.warn: "!", Status.fail: "✗", Status.skip: "–"}


def _render_text(report: DoctorReport) -> str:
    lines = [
        f"Hannibal Doctor · v{report.hannibal_version} · "
        f"profile={report.profile} · {report.overall.upper()}",
    ]
    for r in report.results:
        lines.append(f"  {_GLYPH.get(r.status, '?')} [{r.group}] {r.label}"
                     + (f" — {r.detail}" if r.detail else ""))
        if r.status == Status.fail and r.fix:
            lines.append(f"      fix: {r.fix}")
    s = report.summary
    lines.append(f"summary: {s.get('ok', 0)} ok · {s.get('warn', 0)} warn · "
                 f"{s.get('fail', 0)} fail · {s.get('skip', 0)} skip")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hannibal-doctor",
        description="Run the Hannibal self-check; exit non-zero if any check fails.")
    ap.add_argument("--only", nargs="+", metavar="GROUP",
                    help="limit to these check groups (e.g. tools runtime)")
    ap.add_argument("--json", action="store_true", help="emit the full report as JSON")
    args = ap.parse_args(argv)

    report = run_diagnostics(profile="fast", only=args.only)
    print(report.model_dump_json(indent=2) if args.json else _render_text(report))
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
