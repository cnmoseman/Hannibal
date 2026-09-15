"""CP degrade-stub for HC's ``src.osint.active_funnel.model``.

``report_full`` and ``exec_report`` import ``STAGE_ORDER`` and ``Stage`` at (or
near) module load — NOT inside the try/except that wraps the ``load_funnel()``
CALL — so these names must resolve cleanly even though the Command Post never has
an active-recon funnel in Tier-1. They are only *used* (``STAGE_ORDER.index(...)``)
after a ``if not funnel.nodes`` guard that is always True here, so the stub only
needs to satisfy the import and the enum lookup ``Stage.LIVENESS``.
"""
from __future__ import annotations

from enum import Enum


class Stage(str, Enum):
    """The staged active-recon ladder (names mirror HC so any index math is sane)."""
    SEED = "seed"
    RESOLVE = "resolve"
    LIVENESS = "liveness"
    VISUAL = "visual"
    FINGERPRINT = "fingerprint"
    PORTS = "ports"
    DEEP = "deep"
    SELECT = "select"


STAGE_ORDER: list[Stage] = [
    Stage.SEED, Stage.RESOLVE, Stage.LIVENESS, Stage.VISUAL,
    Stage.FINGERPRINT, Stage.PORTS, Stage.DEEP, Stage.SELECT,
]


class Node:  # pragma: no cover - never instantiated on the empty CP path
    """Placeholder funnel node (the CP holds no funnel; kept for import fidelity)."""
    def __init__(self) -> None:
        self.value = ""
        self.stage = Stage.SEED
        self.data: dict = {}


class Funnel:
    """An always-empty funnel. ``nodes`` is an empty dict so every caller's
    ``if not funnel.nodes`` / ``if funnel.nodes`` guard short-circuits to the
    'no funnel' branch (the Active Recon section drops)."""
    def __init__(self) -> None:
        self.nodes: dict = {}

    def counts(self) -> dict:
        return {}

    def alive_nodes(self) -> list:
        return []
