"""OSINT API — SSE streaming run and result storage.

Split into submodules (runs, screenshots, initial_access, services, findings,
report, exec_editor). This package facade keeps the import surface stable:
`router`, plus the helpers imported by tests and sibling route modules."""
from ._router import router as router  # noqa: PLC0414  re-exported (main.py, tests)

# Register each submodule's routes on the shared `router` (import side-effect).
from . import (  # noqa: F401,E402
    runs,
    screenshots,
    initial_access,
    services,
    findings,
    report,
    exec_editor,
)

# Re-exports consumed outside this package (tests + sibling routes).
from .initial_access import _persist_gowitness_subs  # noqa: F401,E402
from .exec_editor import (  # noqa: F401,E402
    _exec_report_surface,
    _validate_exec_overrides,
    _merge_override_patch,
    _split_reply_patch,
)
from src.api.routes.report_common import _esc  # noqa: F401,E402
from src.api.routes.exec_report import (  # noqa: F401,E402
    _build_exec_report_html,
    _apply_table_edits,
)
