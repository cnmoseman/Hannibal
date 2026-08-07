"""Audit L4: deleting a tool YAML must unload ONLY that tool. The old prefix match
(`name.startswith(name)`) unloaded unrelated tools whose name was a prefix — deleting
httpx.yaml also removed tool `http`."""
import src.tools.registry as reg


def _write(tmp_path, fname, toolname):
    p = tmp_path / fname
    p.write_text(f"name: {toolname}\npurpose: test\nbinary: {toolname}\n")
    return p


def test_unload_leaves_prefix_named_sibling(tmp_path):
    saved = (dict(reg._registry), dict(reg._file_tools), dict(reg._errors))
    try:
        reg._registry.clear(); reg._file_tools.clear(); reg._errors.clear()
        http = _write(tmp_path, "http.yaml", "http")
        httpx = _write(tmp_path, "httpx.yaml", "httpx")
        reg._load_file(http)
        reg._load_file(httpx)
        assert {"http", "httpx"} <= set(reg._registry)

        reg._unload_file(httpx)
        assert "httpx" not in reg._registry     # the deleted tool is gone
        assert "http" in reg._registry          # the prefix-named sibling survives (L4)
    finally:
        reg._registry.clear(); reg._registry.update(saved[0])
        reg._file_tools.clear(); reg._file_tools.update(saved[1])
        reg._errors.clear(); reg._errors.update(saved[2])


def test_unload_removes_tool_when_name_differs_from_filename(tmp_path):
    # The file→tool map unloads by what the file defined, not the filename stem.
    saved = (dict(reg._registry), dict(reg._file_tools), dict(reg._errors))
    try:
        reg._registry.clear(); reg._file_tools.clear(); reg._errors.clear()
        f = _write(tmp_path, "scanner.yaml", "nmap-fast")
        reg._load_file(f)
        assert "nmap-fast" in reg._registry
        reg._unload_file(f)
        assert "nmap-fast" not in reg._registry
    finally:
        reg._registry.clear(); reg._registry.update(saved[0])
        reg._file_tools.clear(); reg._file_tools.update(saved[1])
        reg._errors.clear(); reg._errors.update(saved[2])
