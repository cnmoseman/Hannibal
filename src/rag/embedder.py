"""Local, in-process text embedder for the Engagement Intel RAG.

fastembed (ONNX) — private, offline after the one-time model download, no API key,
no data egress (engagement intel is sensitive client/federal data) and independent of
the remote chat LLM. The model is lazy-loaded and cached process-wide so the first
embed pays the load cost and the rest are cheap.

Embeddings are L2-normalized, so cosine similarity == dot product downstream.
"""
from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading

import numpy as np

log = logging.getLogger(__name__)

# Small, fast, English retrieval model (384-dim). Auto-downloads once, then offline.
EMBED_MODEL = "BAAI/bge-small-en-v1.5"
EMBED_DIM = 384


def _embed_batch() -> int:
    """Rows per onnxruntime inference call. This is the DOMINANT memory knob: the transient
    attention/activation buffers scale with batch_size (attention ~ batch x heads x seq^2), and
    onnxruntime commits that high-water mark for the session's life and never returns it. fastembed
    defaults to 256, which measured ~1.2 GB RSS per embed pass on this model; batch_size=16 lands
    ~30 MB above baseline for the SAME throughput (wall-time is unchanged — same total work).
    Override with HANNIBAL_EMBED_BATCH."""
    try:
        return max(1, int(os.getenv("HANNIBAL_EMBED_BATCH", "16")))
    except ValueError:
        return 16

_model = None
_lock = threading.Lock()


def _embed_concurrency() -> int:
    """Max concurrent embeds. Each in-flight embed holds a batch's worth of onnxruntime
    activation memory (see _embed_batch), so concurrency multiplies that peak and pegs every
    core, starving the request threadpool. Default 2; override HANNIBAL_EMBED_CONCURRENCY."""
    try:
        return max(1, int(os.getenv("HANNIBAL_EMBED_CONCURRENCY", "2")))
    except ValueError:
        return 2


# Bounds how many embeds run at once (across the query path, background reindex, and manual
# reindex) so memory and CPU stay predictable on constrained hosts.
_embed_gate = threading.BoundedSemaphore(_embed_concurrency())


def _get_model():
    """Lazily construct and cache the fastembed model (thread-safe)."""
    global _model
    if _model is None:
        with _lock:
            if _model is None:
                try:
                    from fastembed import TextEmbedding
                except ImportError as exc:  # dependency not installed on this host
                    raise RuntimeError(
                        "fastembed is not installed — run `uv add fastembed` (or "
                        "`pip install fastembed`) to enable engagement intel search."
                    ) from exc
                # Cap ONNX threads on constrained hosts to keep the load/embed spike from
                # pegging the box (set HANNIBAL_EMBED_THREADS=1 or 2). Default = library auto.
                kwargs = {}
                threads = os.getenv("HANNIBAL_EMBED_THREADS")
                if threads and threads.isdigit():
                    kwargs["threads"] = int(threads)
                else:
                    # Default-cap onnxruntime threads so a bulk embed can't peg every core
                    # (which starves the request threadpool). Small model — a few threads is
                    # plenty; override with HANNIBAL_EMBED_THREADS.
                    kwargs["threads"] = min(4, os.cpu_count() or 4)
                log.info("loading local embedder %s (first use downloads the model)", EMBED_MODEL)
                _model = TextEmbedding(model_name=EMBED_MODEL, **kwargs)
    return _model


def _normalize(vecs: np.ndarray) -> np.ndarray:
    """L2-normalize rows so cosine similarity reduces to a dot product."""
    norms = np.linalg.norm(vecs, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return (vecs / norms).astype(np.float32)


def embed_texts(texts: list[str]) -> np.ndarray:
    """Embed a list of texts → (N, EMBED_DIM) float32, L2-normalized. Empty in → (0, DIM)."""
    if not texts:
        return np.zeros((0, EMBED_DIM), dtype=np.float32)
    model = _get_model()
    with _embed_gate:  # bound concurrent onnxruntime inference (memory + CPU)
        # batch_size is the dominant memory lever — see _embed_batch(). Without it fastembed
        # uses 256 and RSS balloons to ~1.2 GB per pass (x concurrency => multi-GB, held).
        vecs = np.array(list(model.embed(texts, batch_size=_embed_batch())), dtype=np.float32)
    return _normalize(vecs)


def embed_query(text: str) -> np.ndarray:
    """Embed a single query → (EMBED_DIM,) float32, L2-normalized."""
    out = embed_texts([text or ""])
    return out[0] if len(out) else np.zeros((EMBED_DIM,), dtype=np.float32)


def is_available() -> bool:
    """True if fastembed can be imported (does NOT trigger a model download)."""
    try:
        import fastembed  # noqa: F401
        return True
    except ImportError:
        return False


def run_embedder_selftest(timeout: float = 120.0) -> bool:
    """Prove the native embedder can load and embed in an ISOLATED child process before we
    ever load it in this one. onnxruntime can die by *signal* — SIGILL on a CPU/VM without
    the AVX instructions its wheel is built for, or SIGKILL from the OOM-killer — which a
    Python ``try/except`` cannot catch; run in-process it takes the whole API server down.

    Returns True only on a clean child exit. Any crash (negative return code == killed by
    signal), non-zero exit, timeout, or launch error returns False so the caller can disable
    intel RAG on this host instead of risking the server."""
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "src.rag._selftest"],
            capture_output=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        log.warning("embedder self-test timed out after %ss — disabling intel RAG on this host", timeout)
        return False
    except Exception as exc:  # could not even launch the probe
        log.warning("embedder self-test could not run (%s) — disabling intel RAG on this host", exc)
        return False
    if proc.returncode == 0:
        return True
    detail = f"killed by signal {-proc.returncode}" if proc.returncode < 0 else f"exit code {proc.returncode}"
    stderr = (proc.stderr or b"").decode(errors="replace").strip().splitlines()
    log.warning(
        "embedder self-test failed (%s) — intel RAG disabled on this host; chat falls back to "
        "digest + structured context. %s", detail, stderr[-1] if stderr else "",
    )
    return False
