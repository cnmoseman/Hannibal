# Bundled tech wordlists

Content-discovery wordlists that Hannibal ships itself because the Kali `seclists`
package (`.deb`) **trims** them, even though upstream SecLists includes them. Without
these, `_TECH_MAP` (see `src/osint/wordlists.py`) can't resolve the corresponding tech,
so the chat/scanner falls back to a generic list instead of the product-specific one.

| File | Tech | Source |
|------|------|--------|
| `Grafana.txt` | Grafana | SecLists `Discovery/Web-Content/Service-Specific/Grafana.txt` |
| `GitLab.txt`  | GitLab  | SecLists `Discovery/Web-Content/Service-Specific/GitLab.txt`  |

**Provenance:** copied verbatim from [danielmiessler/SecLists](https://github.com/danielmiessler/SecLists)
(MIT License). Refresh from the same upstream paths if they drift.

`find_wordlist_for_tech()` prefers the installed seclists path and falls back to these
only when the package trims the tech's list — so a full seclists install is still used
when present.
