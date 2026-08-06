#!/usr/bin/env python3
"""Refresh the User-Agent repository (data/user_agents.json) from an upstream that tracks
live browser versions, so Hannibal's request rotation never goes stale.

Thin CLI over src/osint/user_agents.py (the same code the Settings-tab button uses). Safe to
re-run (idempotent) and best-effort — on total network failure it leaves the existing file
untouched and exits non-zero, so the built-in fallback keeps serving.

Usage:
    python scripts/refresh_user_agents.py           # write data/user_agents.json
    python scripts/refresh_user_agents.py --print    # print, don't write
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.osint import user_agents as ua  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--print", action="store_true", dest="dry", help="print instead of writing")
    args = ap.parse_args()
    try:
        if args.dry:
            uas, source = ua.fetch_current_uas()
            print(json.dumps({"source": source, "count": len(ua.build_personas(uas)),
                              "user_agents": [p["ua"] for p in ua.build_personas(uas)]}, indent=2))
        else:
            payload = ua.refresh_repository()
            print(f"[+] Wrote {payload['count']} user-agents to {ua.DATA_PATH} "
                  f"(source: {payload['source']})")
    except Exception as exc:  # noqa: BLE001
        print(f"[!] UA refresh failed, leaving existing repository untouched: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
