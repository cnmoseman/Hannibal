"""Doctor diagnostic check groups. Re-exports the group runners for convenience."""
from src.doctor.checks.runtime import run_runtime_checks
from src.doctor.checks.tools import run_tools_checks

__all__ = ["run_tools_checks", "run_runtime_checks"]
