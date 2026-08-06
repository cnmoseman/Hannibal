"""Seclists wordlist discovery and tech-aware selection for content discovery."""
import os
from pathlib import Path
from functools import lru_cache

_SECLISTS_ROOTS = [
    Path("/usr/share/seclists"),
    Path("/usr/share/wordlists/seclists"),
]
_WEB_CONTENT = "Discovery/Web-Content"

# Tech-specific lists that Hannibal SHIPS itself, because the Kali `seclists` package trims
# them out of the .deb even though upstream SecLists has them (verified: Grafana/GitLab are
# absent from the 2025.3 package). Anchored to the repo so they resolve no matter how — or
# whether — seclists is installed. Keyword → bundled filename under data/tech_wordlists/.
_BUNDLED_DIR = Path(__file__).resolve().parents[2] / "data" / "tech_wordlists"
_BUNDLED_TECH: dict[str, str] = {
    "grafana": "Grafana.txt",
    "gitlab": "GitLab.txt",
}


def _bundled_for(keyword: str) -> Path | None:
    """The repo-bundled wordlist for a tech keyword, if we ship one and it's present."""
    fn = _BUNDLED_TECH.get(keyword)
    if fn:
        p = _BUNDLED_DIR / fn
        if p.exists():
            return p
    return None

# Tech keyword (lowercase substring match) → candidate wordlist paths relative
# to the Web-Content directory. First existing file wins, so each list is ordered
# newest-layout-first then older/legacy paths — the SecLists tree renames and moves
# files between releases (validated against SecLists 2025.3), and keeping the legacy
# names as fallbacks means the map still resolves on older installs.
_TECH_MAP: dict[str, list[str]] = {
    "gitlab":      ["Service-Specific/GitLab.txt", "CMS/gitlab.txt"],   # upstream/newer; Kali 2025.3 trims it
    "wordpress":   ["CMS/wordpress.fuzz.txt", "CMS/wordpress_codex_files_active.txt", "CMS/WordPress/wordpress.fuzz.txt"],
    "drupal":      ["CMS/Drupal.txt", "CMS/trickest-cms-wordlist/drupal.txt", "CMS/drupal.txt"],
    "joomla":      ["CMS/trickest-cms-wordlist/joomla.txt", "CMS/joomla.txt"],
    "magento":     ["CMS/trickest-cms-wordlist/magento.txt", "CMS/sitemap-magento.txt", "CMS/magento.txt"],
    "prestashop":  ["CMS/trickest-cms-wordlist/prestashop.txt", "CMS/prestashop.txt"],
    "opencart":    ["CMS/trickest-cms-wordlist/opencart.txt", "CMS/opencart.txt"],
    "moodle":      ["CMS/moodle.txt"],   # no dedicated Moodle list upstream; falls back to raft
    "confluence":  ["Service-Specific/confluence-administration.txt", "CMS/confluence.txt"],
    "jira":        ["CMS/jira.txt"],     # no dedicated Jira list upstream; falls back to raft
    "sharepoint":  ["CMS/Sharepoint.txt", "CMS/sharepoint.txt"],
    "jenkins":     ["Service-Specific/Jenkins-Hudson.txt", "jenkins-hudson.txt"],
    "tomcat":      ["Web-Servers/Apache-Tomcat.txt", "CMS/trickest-cms-wordlist/tomcat.txt", "Apache.fuzz.txt"],
    "spring":      ["Programming-Language-Specific/Java-Spring-Boot.txt", "spring-boot.txt"],
    "django":      ["CMS/Django.txt", "django.txt"],
    "flask":       ["flask.txt"],        # no dedicated Flask list upstream; falls back to raft
    "grafana":     ["Service-Specific/Grafana.txt", "grafana.txt"],   # upstream/newer; Kali 2025.3 trims it
    "swagger":     ["Service-Specific/Swagger.txt", "swagger.txt"],
    "php":         ["Programming-Language-Specific/PHP.fuzz.txt", "PHP.fuzz.txt"],
    "api":         ["api/api-endpoints.txt"],
}

_DEFAULT_WORDLISTS = [
    "raft-medium-directories.txt",
    "raft-small-directories.txt",
    "common.txt",
]

# General-purpose Web-Content lists, preference order, with a short purpose label.
# Only ones that actually exist on disk are ever surfaced (see available_wordlists).
_GENERAL_WORDLISTS: list[tuple[str, str]] = [
    ("directories, balanced", "raft-medium-directories.txt"),
    ("files, balanced",       "raft-medium-files.txt"),
    ("words, balanced",       "raft-medium-words.txt"),
    ("small/fast",            "common.txt"),
    ("large/thorough",        "big.txt"),
    ("high-signal quick hits", "quickhits.txt"),
]

# Last-resort content-discovery lists when seclists is absent (checked in order).
_DIRB_FALLBACKS = [
    "/usr/share/dirb/wordlists/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
]


def _dirb_fallback() -> str | None:
    """First existing non-seclists content-discovery wordlist, else None."""
    for fb in _DIRB_FALLBACKS:
        if Path(fb).exists():
            return fb
    return None


def seclists_root() -> Path | None:
    """Return the first existing seclists installation root."""
    for r in _SECLISTS_ROOTS:
        if r.exists():
            return r
    return None


def web_content_dir() -> Path | None:
    """Return Discovery/Web-Content if seclists is installed, else None."""
    root = seclists_root()
    return (root / _WEB_CONTENT) if root and (root / _WEB_CONTENT).exists() else None


@lru_cache(maxsize=1)
def list_wordlists() -> list[dict]:
    """Return all .txt wordlists under Discovery/Web-Content (cached after first call)."""
    wcd = web_content_dir()
    if not wcd:
        return []
    results = []
    for path in sorted(wcd.rglob("*.txt")):
        rel = path.relative_to(wcd)
        results.append({
            "name": path.stem,
            "path": str(path),
            "relative": str(rel),
            "category": str(rel.parts[0]) if len(rel.parts) > 1 else "general",
            "size_kb": round(path.stat().st_size / 1024),
        })
    return results


def find_wordlist_for_tech(tech: str) -> str | None:
    """Return the best wordlist path for a given technology string, or None.

    Prefers the installed seclists path; if this seclists build trims that tech's list
    (e.g. Kali strips Grafana/GitLab), falls back to the copy Hannibal bundles — so a
    mapped tech still resolves even when the package is incomplete or seclists is absent."""
    tech_lower = tech.lower()
    wcd = web_content_dir()
    for keyword, candidates in _TECH_MAP.items():
        if keyword in tech_lower:
            if wcd:
                for c in candidates:
                    p = wcd / c
                    if p.exists():
                        return str(p)
            bundled = _bundled_for(keyword)
            if bundled:
                return str(bundled)
    return None


def select_wordlist(technologies: list[str] | None = None) -> str | None:
    """Pick the best available wordlist for the given tech stack.

    Tries tech-specific lists first, then raft-medium → raft-small → common,
    then falls back to dirb common.txt as a last resort.
    """
    if technologies:
        for tech in (technologies or []):
            wl = find_wordlist_for_tech(tech)
            if wl:
                return wl
    wcd = web_content_dir()
    if wcd:
        for name in _DEFAULT_WORDLISTS:
            p = wcd / name
            if p.exists():
                return str(p)
    # dirb fallback (installed without seclists)
    fb = _dirb_fallback()
    if fb:
        return fb
    return None


def available_wordlists() -> dict:
    """The concrete, on-disk content-discovery wordlists, as ABSOLUTE paths — the ground
    truth for both scanners and LLM context. Shape:
        {"general": [(label, path), …], "tech": {tech: path, …}, "fallback": path|None}
    Only files that actually exist are included, so nothing here can point at a missing
    path. `general`/`tech` are empty when seclists is absent (see `fallback`)."""
    wcd = web_content_dir()
    if not wcd:
        return {"general": [], "tech": {}, "fallback": _dirb_fallback()}
    general = [(lbl, str(wcd / rel)) for lbl, rel in _GENERAL_WORDLISTS if (wcd / rel).exists()]
    tech = {}
    for t in _TECH_MAP:
        p = find_wordlist_for_tech(t)
        if p:
            tech[t] = p
    return {"general": general, "tech": tech, "fallback": _dirb_fallback()}


def wordlist_summary() -> str:
    """Grounding block for LLM context injection: the EXACT installed wordlist paths the
    model may cite. Listing real absolute paths (and forbidding invented ones) stops the
    model guessing filenames that don't exist in this install — the tool command then
    always references a real file, so ffuf/feroxbuster/dirb/gobuster runs never fail on a
    missing -w path. Mirrors what select_wordlist() would pick, so chat + scanners agree."""
    wl = available_wordlists()
    if not wl["general"]:
        fb = wl["fallback"]
        if fb:
            return (f"SecLists is NOT installed. The only installed content-discovery wordlist is "
                    f"{fb}. Use this EXACT path for any -w/--wordlist flag; never cite a "
                    f"/usr/share/seclists/... path — it does not exist here.")
        return ("No content-discovery wordlist is installed (no SecLists, no dirb). Do not emit a "
                "-w/--wordlist flag; tell the operator to install seclists first.")
    gen = "; ".join(f"{p} ({lbl})" for lbl, p in wl["general"])
    tech = "; ".join(f"{t} → {p}" for t, p in wl["tech"].items())
    out = ("Use ONLY these EXACT installed wordlist paths for any -w/--wordlist flag (ffuf, "
           "feroxbuster, dirb, dirbuster, gobuster). NEVER invent or guess a wordlist filename "
           f"or path — every path below is verified on disk.\nGeneral-purpose: {gen}.")
    if tech:
        out += f"\nTech-specific (prefer when the target stack matches): {tech}."
    return out
