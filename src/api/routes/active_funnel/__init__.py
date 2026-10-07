"""Active-recon funnel API — seed from passive, advance the quiet stages (SSE),
the per-host scan actions, exports, CVE/AI enrichment, and scope application.

Split into submodules (exports, lifecycle, advance, enrich, nodes, scope). This
package facade keeps the import surface stable: `router`, plus the helpers and
the model that tests import."""
from ._router import router as router  # noqa: PLC0414  re-exported (main.py, tests)

# Register each submodule's routes on the shared `router` (import side-effect).
from . import (  # noqa: F401,E402
    exports,
    lifecycle,
    advance,
    enrich,
    nodes,
    scope,
)

# Re-exports consumed outside this package (tests).
from ._common import _node_dict, _state_dict  # noqa: F401,E402
from .exports import _csv_cell  # noqa: F401,E402
from .scope import ScopeCandidatesRequest, apply_scope_candidates  # noqa: F401,E402
