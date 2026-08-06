"""CLI: run a recon file through the same parser the Parser tab uses.

Reproduces Hannibal's /api/parser/analyze output on the command line so results
can be inspected/compared outside the browser.

    uv run python scripts/parse_file.py <path> [top_n]
"""
import sys

from src.parsers import analyze_uploads


def main() -> None:
    if len(sys.argv) < 2:
        print("usage: parse_file.py <path> [top_n]")
        raise SystemExit(2)
    path = sys.argv[1]
    top_n = int(sys.argv[2]) if len(sys.argv) > 2 else 30

    with open(path, "rb") as f:
        data = f.read()
    name = path.replace("\\", "/").rsplit("/", 1)[-1]

    res = analyze_uploads([(name, data)])

    print(f"FILE:    {name} ({len(data) / 1024 / 1024:.1f} MB)")
    print(f"SOURCES: {res['sources']}")
    print(f"STATS:   {res['stats']}")
    print(f"SEVERITY:{res['severity_counts']}")
    print(f"TARGETS: {res['target_count']}")
    if res["warnings"]:
        print("WARNINGS:")
        for w in res["warnings"][:20]:
            print("  -", w)
    print(f"\nTOP {min(top_n, res['target_count'])} TARGETS:")
    for t in res["targets"][:top_n]:
        print(f"  [{t['severity']:>8}] {t['score']:>5}  {t['type']:<10} {t['name']}  tags={t['tags']}")
        for r in t["reasons"]:
            print(f"             - ({r['severity']}) {r['text']}")


if __name__ == "__main__":
    main()
