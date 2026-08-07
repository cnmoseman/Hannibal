"""Hot-loading tool registry.

Watches the tools/ directory and reloads definitions on file changes.
Invalid definitions are logged and skipped — they never silently pass.
"""
from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Optional

import yaml
from pydantic import ValidationError
from watchdog.events import FileSystemEventHandler, FileSystemEvent
from watchdog.observers import Observer

from src.tools.schema import ToolDefinition

log = logging.getLogger(__name__)

_registry: dict[str, ToolDefinition] = {}
_errors: dict[str, str] = {}          # filename → error message for bad definitions
_file_tools: dict[str, str] = {}      # source filename → the tool name it defined (audit L4)
_disabled: set[str] = set()           # tool names explicitly disabled by operator
_lock = threading.RLock()
_observer: Optional[Observer] = None


def _load_file(path: Path) -> None:
    """Load (or reload) a single YAML tool definition."""
    with _lock:
        try:
            with open(path, encoding="utf-8") as f:
                raw = yaml.safe_load(f)
            if raw is None:
                raise ValueError("File is empty or contains only comments")
            tool = ToolDefinition.model_validate(raw)
            _registry[tool.name] = tool
            _file_tools[path.name] = tool.name
            _errors.pop(path.name, None)
            log.info("Tool loaded: %s from %s", tool.name, path.name)
        except (ValidationError, ValueError, yaml.YAMLError) as exc:
            _errors[path.name] = str(exc)
            log.error("Bad tool definition in %s: %s", path.name, exc)


def _unload_file(path: Path) -> None:
    with _lock:
        # Unload EXACTLY the tool this file defined, via the file→tool map. The old
        # `name.startswith(name)` prefix fallback unloaded unrelated tools whose name
        # was a prefix of the deleted file (deleting httpx.yaml also killed tool
        # 'http'). See audit L4.
        name = _file_tools.pop(path.name, None)
        if name is None and Path(path).stem in _registry:
            name = Path(path).stem  # fallback: exact stem only, never a prefix match
        if name and name in _registry:
            del _registry[name]
            log.info("Tool unloaded: %s", name)
        _errors.pop(path.name, None)


class _Handler(FileSystemEventHandler):
    def on_created(self, event: FileSystemEvent) -> None:
        p = Path(str(event.src_path))
        if p.suffix in (".yaml", ".yml") and not p.name.startswith("."):
            _load_file(p)

    def on_modified(self, event: FileSystemEvent) -> None:
        p = Path(str(event.src_path))
        if p.suffix in (".yaml", ".yml") and not p.name.startswith("."):
            _load_file(p)

    def on_deleted(self, event: FileSystemEvent) -> None:
        _unload_file(Path(str(event.src_path)))


def load_all(tools_dir: str) -> None:
    """Initial load of all tool definitions from directory."""
    d = Path(tools_dir)
    if not d.exists():
        log.warning("Tools directory %s does not exist", tools_dir)
        return
    for path in sorted(d.glob("*.yaml")):
        _load_file(path)
    for path in sorted(d.glob("*.yml")):
        _load_file(path)


def start_watcher(tools_dir: str) -> None:
    """Start background watchdog observer for hot-reloading."""
    global _observer
    if _observer is not None:
        return
    d = Path(tools_dir)
    d.mkdir(parents=True, exist_ok=True)
    _observer = Observer()
    _observer.schedule(_Handler(), str(d), recursive=False)
    _observer.daemon = True
    _observer.start()
    log.info("Tool registry watching: %s", d)


def stop_watcher() -> None:
    global _observer
    if _observer:
        _observer.stop()
        _observer.join()
        _observer = None


def set_tool_enabled(name: str, enabled: bool) -> bool:
    """Enable or disable a tool by name. Returns False if tool not found."""
    with _lock:
        if name not in _registry:
            return False
        if enabled:
            _disabled.discard(name)
        else:
            _disabled.add(name)
        return True


def is_tool_enabled(name: str) -> bool:
    with _lock:
        return name not in _disabled


def get_tool(name: str) -> Optional[ToolDefinition]:
    with _lock:
        return _registry.get(name)


def list_tools() -> list[ToolDefinition]:
    with _lock:
        return list(_registry.values())


def list_enabled_tools() -> list[ToolDefinition]:
    with _lock:
        return [t for t in _registry.values() if t.name not in _disabled]


def get_errors() -> dict[str, str]:
    with _lock:
        return dict(_errors)


def non_runnable_binaries() -> set[str]:
    """Lower-cased binary names of tools flagged `runnable: false` (reference-only,
    e.g. mimikatz). The executor blocks these; the chat UI omits their Run button."""
    with _lock:
        return {t.binary.lower() for t in _registry.values()
                if t.binary and not getattr(t, "runnable", True)}


def gui_binaries() -> set[str]:
    """Lower-cased binary names of tools flagged `gui: true` (graphical desktop apps,
    e.g. burpsuite). The executor launches these detached and returns immediately — it
    never streams their output — so opening a GUI can't block the command pipeline."""
    with _lock:
        return {t.binary.lower() for t in _registry.values()
                if t.binary and getattr(t, "gui", False)}


def get_registry_summary() -> dict:
    with _lock:
        return {
            "loaded": [t.name for t in _registry.values()],
            "errors": dict(_errors),
        }
