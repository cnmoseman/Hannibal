"""Isolated embedder health probe — run as ``python -m src.rag._selftest``.

Exits 0 iff the local fastembed/onnxruntime embedder can load and embed a short string.
Any *native* crash (SIGILL on a CPU/VM without the AVX instructions onnxruntime is built
for, or an OOM-kill under memory pressure) terminates THIS child process by signal — which
the parent reads as a failed self-test and disables intel RAG, keeping the API server alive
instead of dying mid-chat. Kept tiny and dependency-light so a failure implicates the
embedder, not this script.
"""
from __future__ import annotations

import sys


def main() -> int:
    try:
        from src.rag.embedder import EMBED_DIM, embed_query
    except Exception as exc:  # fastembed missing / import-time failure
        print(f"selftest import error: {exc}", file=sys.stderr)
        return 2
    try:
        vec = embed_query("hannibal embedder self-test")
    except Exception as exc:  # a catchable failure (still means "don't use it")
        print(f"selftest embed error: {exc}", file=sys.stderr)
        return 4
    shape = getattr(vec, "shape", None)
    if shape != (EMBED_DIM,):
        print(f"selftest bad shape: {shape!r}", file=sys.stderr)
        return 3
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
