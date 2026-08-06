"""Server-side HTML → PDF via headless Chromium (Playwright).

Why this exists: a browser's "Save as PDF" dialog imposes its own page margins and
overrides the document's `@page` / `position:fixed` rules, so a running header/footer
can never be pinned to the paper edge that way (this bit us repeatedly on the exec
report in Firefox). Chromium's `Page.printToPDF` — driven here through Playwright —
paints the header/footer into the page-margin band itself via `headerTemplate` /
`footerTemplate`, exactly like the proven `cgi/render_fixed.js` pipeline. That is the
only reliable way to get an edge-anchored running header/footer with page numbers.

Uses the system Chromium (`/usr/bin/chromium`) via `executable_path`, so there is no
multi-hundred-MB Playwright browser download (and we sidestep the bundled-chromium
breakage seen with the Playwright MCP).
"""
from __future__ import annotations

import os
import shutil

# Probed in order; `HANNIBAL_CHROMIUM` overrides everything.
_CHROMIUM_CANDIDATES = (
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
)

# A4 with a generous top/bottom band for the running header/footer, modest sides.
DEFAULT_MARGIN = {"top": "16mm", "bottom": "15mm", "left": "13mm", "right": "13mm"}


class PdfRenderError(RuntimeError):
    """Raised when the PDF cannot be produced (missing Chromium / Playwright)."""


def chromium_path() -> str | None:
    """Locate a usable Chromium/Chrome binary, or None if none is installed."""
    env = os.environ.get("HANNIBAL_CHROMIUM")
    if env and os.path.exists(env):
        return env
    for cand in _CHROMIUM_CANDIDATES:
        if os.path.exists(cand):
            return cand
    return (shutil.which("chromium") or shutil.which("chromium-browser")
            or shutil.which("google-chrome"))


def html_to_pdf(html: str, *, header_html: str = "<div></div>",
                footer_html: str = "<div></div>",
                margin: dict | None = None, skip_first: bool = True) -> bytes:
    """Render a full HTML document to PDF bytes with an engine-painted header/footer.

    `header_html` / `footer_html` are Chromium print templates: inline-styled HTML that
    may use the magic classes `pageNumber`, `totalPages`, `title`, `url`, `date`. They
    render inside the page-margin band, so `margin` must reserve room for them.

    `skip_first=True` keeps the running header/footer OFF the cover/title page: page 1 is
    re-rendered with no header/footer and spliced in front of pages 2…N. Both passes use
    the same document + margins, so layout and page numbering stay consistent (the body
    keeps its continuous "Page 2 / N …" numbering).

    This is a SYNC (blocking) call — invoke it off the event loop, e.g. via
    `starlette.concurrency.run_in_threadpool`, since the sync Playwright API refuses to
    run inside a live asyncio loop.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:  # dependency not installed yet
        raise PdfRenderError(
            "playwright is not installed — run `uv sync` (it is a project dependency)."
        ) from exc

    exe = chromium_path()
    if not exe:
        raise PdfRenderError(
            "no Chromium/Chrome binary found — install one (e.g. `sudo apt install chromium`) "
            "or set HANNIBAL_CHROMIUM to its path."
        )

    margin = margin or DEFAULT_MARGIN
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=exe,
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )
        try:
            page = browser.new_page()
            # Inline styles + (optional) data-URI assets only; 'load' is enough and avoids
            # hanging on networkidle if anything references an unreachable URL.
            page.set_content(html, wait_until="load")
            full = page.pdf(
                format="A4",
                print_background=True,
                display_header_footer=True,
                header_template=header_html,
                footer_template=footer_html,
                margin=margin,
                prefer_css_page_size=False,
            )
            if not skip_first:
                return full
            # Cover page (page 1) WITHOUT the running header/footer.
            cover = page.pdf(
                format="A4",
                print_background=True,
                display_header_footer=False,
                margin=margin,
                prefer_css_page_size=False,
                page_ranges="1",
            )
        finally:
            browser.close()
    return _splice_cover(cover, full)


def _splice_cover(cover_pdf: bytes, full_pdf: bytes) -> bytes:
    """Output = page 1 of `cover_pdf` (no header/footer) + pages 2…N of `full_pdf`.

    If the document is a single page, the body slice is empty → just the clean cover.
    """
    try:
        from pypdf import PdfReader, PdfWriter
    except ImportError as exc:
        raise PdfRenderError("pypdf is not installed — run `uv sync`.") from exc
    import io

    cover = PdfReader(io.BytesIO(cover_pdf))
    full = PdfReader(io.BytesIO(full_pdf))
    writer = PdfWriter()
    writer.add_page(cover.pages[0])
    for pg in full.pages[1:]:
        writer.add_page(pg)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()
