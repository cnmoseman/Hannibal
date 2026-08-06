"""Google dork query generation for OSINT reconnaissance."""
from __future__ import annotations

import urllib.parse
from pathlib import Path

_CONFIG_DIR = Path(__file__).resolve().parents[2] / "config"

# Terse built-in used only if the editable rubric files are missing; the .md files are the
# source of truth and where the criteria should be tuned.
_DORK_RUBRIC_FALLBACK = (
    "Classify each Google-dork hit. Keep only genuine matches (not passing mentions or "
    "boilerplate; a 404 / placeholder / empty file is not a finding). category = exactly one "
    "of login_portal (login/sign-in/admin/SSO), document (pdf/.env/config/backup/source/…), "
    "or other (exposed db/API/camera/git/…). severity = exactly one of "
    "critical|high|medium|low|info, rated by worst plausible impact: exposed secrets/db/admin "
    "= critical; sensitive docs or a sensitive portal = high; generic login/config = medium; "
    "low-sensitivity = low; benign = info."
)


def load_dork_rubric() -> str:
    """Shared severity scale + dork classification criteria (config/severity_scale.md +
    config/dork_classification_rubric.md), concatenated, for the dork LLM prompts to prepend
    so all three runners judge a hit identically. Falls back to a terse built-in if the files
    are missing. The runners keep their own input/output schema — this is criteria only."""
    parts = []
    for name in ("severity_scale.md", "dork_classification_rubric.md"):
        try:
            parts.append((_CONFIG_DIR / name).read_text(encoding="utf-8").strip())
        except OSError:
            pass
    return "\n\n".join(parts) if parts else _DORK_RUBRIC_FALLBACK


DORK_CATEGORY_LABELS = {
    "documents": "Document Discovery",
    "classified": "Confidential / Classified Markings",
    "pii_markings": "PII / HR-Sensitive Data",
    "files": "Config & Secret Files",
    "admin": "Admin & Login Pages",
    "config": "Config & Exposed Files",
    "cameras": "Exposed Cameras",
    "databases": "Exposed Databases",
    "email_harvest": "Email Harvesting",
    "subdomains": "Subdomain Discovery",
    "vulnerabilities": "Error & Debug Pages",
    "social": "Social Media Presence",
    # ── Attack surface / endpoints ──
    "php_params": "PHP Endpoints (params)",
    "api": "API Endpoints",
    "api_docs": "API Docs & Swagger",
    "inurl_keywords": "High-Signal Path Keywords",
    "test_envs": "Test / Staging Environments",
    "file_upload": "File Upload Endpoints",
    # ── Parameter-based vuln classes (web app testing) ──
    "params_sqli": "SQLi-Prone Parameters",
    "params_xss": "XSS-Prone Parameters",
    "params_redirect": "Open-Redirect Parameters",
    "params_ssrf": "SSRF-Prone Parameters",
    "params_lfi": "LFI-Prone Parameters",
    "params_rce": "RCE-Prone Parameters",
    "params_sensitive": "Sensitive Parameters (PII)",
    # ── Technology-specific ──
    "aem": "Adobe Experience Manager",
    # ── Off-site / third-party recon (target as a search string) ──
    "code_leaks": "Code & Paste Leaks",
    "cloud_storage": "Cloud Storage Buckets",
    "artifacts": "Artifact & Backend Services",
    "disclosures": "Public Disclosures & Bounty",
}

# ── Reusable operator groups ──────────────────────────────────────────────────
# Google supports parenthesised `OR` groups, so ONE query can cover many file
# types or markings instead of one query per type. Keep each query under ~30
# terms — Google truncates very long queries and complex OR hurts recall.

# Office / document file types (one query instead of eight).
_DOC_TYPES = ("filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx "
              "OR filetype:ppt OR filetype:pptx OR filetype:csv OR filetype:rtf OR filetype:odt")
# Shorter doc set used when also AND-ing a markings group (keeps word count down).
_DOC_TYPES_CORE = ("filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls "
                   "OR filetype:xlsx OR filetype:ppt OR filetype:pptx")
# Config / secret / backup file types.
_SECRET_TYPES = ("filetype:env OR filetype:cfg OR filetype:ini OR filetype:conf OR filetype:yml "
                 "OR filetype:json OR filetype:xml OR filetype:log OR filetype:bak OR filetype:sql")
# "Juicy" extensions favoured in bug-bounty recon — logs, shells, backups, VCS
# metadata, web-server auth files. ext: is Google's alias for filetype:.
_JUICY_TYPES = ("ext:log OR ext:txt OR ext:conf OR ext:cnf OR ext:ini OR ext:env OR ext:sh "
                "OR ext:bak OR ext:backup OR ext:swp OR ext:old OR ext:git OR ext:svn "
                "OR ext:htpasswd OR ext:htaccess")
# Classification / sensitivity markings as quoted phrases (matched anywhere in
# the document body). Split into core + extended so neither query gets too long.
_MARKS_CORE = ('"confidential" OR "proprietary" OR "internal use only" OR "internal only" '
               'OR "CUI" OR "controlled unclassified"')
_MARKS_EXT = ('"not for distribution" OR "do not distribute" OR "company confidential" '
              'OR "trade secret" OR "restricted" OR "privileged and confidential" '
              'OR "sensitive but unclassified" OR "for internal use"')
# PII / HR-sensitive phrases (from leebaird/discover's domain.sh sensitive-data dork).
# Distinct from the corporate-confidentiality markings above — this hunts leaked
# personal/HR data (SSNs, passports, salary/performance records, employee details).
_MARKS_PII = ('"social security number" OR "passport number" OR "date of birth" '
              'OR "employee details" OR "salary report" OR "performance review" '
              'OR "personal information" OR "highly confidential" OR "restricted access" '
              'OR "sensitive data"')
# Exclusions that strip SEC 10-K / government-filing boilerplate, which otherwise floods
# the confidential/PII document dorks with false positives (from leebaird/discover, MIT).
# Appended at the END so if Google truncates the query it degrades to no-filter, never breaks.
_SEC_NOISE = ('-intext:"MANAGEMENT\'S DISCUSSION AND ANALYSIS" '
              '-intext:"General Services Administration" -intext:public')


def _company(target: str) -> str:
    """Derive a rough company name from a domain (strip TLD)."""
    host = target.split("//")[-1].split("/")[0]
    parts = host.split(".")
    if len(parts) >= 2:
        return parts[-2]
    return host


# Each entry: (query_template, description). {target} and {company} are substituted.
DORK_CATEGORIES: dict[str, list[tuple[str, str]]] = {
    "documents": [
        (f"site:{{target}} ({_DOC_TYPES})",
         "All documents (PDF · Office · CSV · RTF) — one combined query"),
    ],
    "classified": [
        (f"site:{{target}} ({_DOC_TYPES_CORE}) ({_MARKS_CORE}) {_SEC_NOISE}",
         "Documents marked confidential / proprietary / internal / CUI"),
        (f"site:{{target}} ({_MARKS_CORE}) {_SEC_NOISE}",
         "Any page (not just docs) marked confidential / proprietary / internal / CUI"),
        (f"site:{{target}} ({_MARKS_EXT}) {_SEC_NOISE}",
         "Extended sensitivity markings (trade secret, restricted, not-for-distribution…)"),
    ],
    "pii_markings": [
        (f"site:{{target}} ({_DOC_TYPES_CORE}) ({_MARKS_PII}) {_SEC_NOISE}",
         "Documents exposing PII / HR data (SSN · passport · salary · performance · employee details)"),
        (f"site:{{target}} ({_MARKS_PII}) {_SEC_NOISE}",
         "Any page exposing PII / HR-sensitive data — one combined query"),
    ],
    "files": [
        (f"site:{{target}} ({_SECRET_TYPES})",
         "Config / secret / backup / log / db-dump files — one combined query"),
        (f"site:{{target}} ({_JUICY_TYPES})",
         "Juicy extensions — logs, shell scripts, backups, .git/.svn, htpasswd/htaccess"),
        ('site:{target} (intext:"BEGIN RSA PRIVATE KEY" OR intext:"BEGIN OPENSSH PRIVATE KEY" OR intext:"-----BEGIN PRIVATE KEY-----")',
         "Exposed private keys"),
        ('site:{target} (intext:"api_key" OR intext:"apikey" OR intext:"secret_key" OR intext:"aws_access_key_id" OR intext:"password=")',
         "Hardcoded credentials / API keys"),
        ('site:{target} (intext:"username" OR intext:"password") (filetype:txt OR filetype:log OR filetype:cfg OR filetype:env OR filetype:sql OR filetype:xls OR filetype:xlsx)',
         "Files whose contents expose username/password pairs"),
    ],
    "admin": [
        ('site:{target} (inurl:login OR inurl:signin OR intitle:login OR intitle:signin OR inurl:secure OR inurl:sso OR inurl:auth)',
         "Login / sign-in / SSO / auth pages — one combined query"),
        ("site:{target} inurl:admin", "Admin pages"),
        ("site:{target} inurl:wp-admin", "WordPress admin"),
        ("site:{target} inurl:administrator", "Administrator pages"),
        ("site:{target} inurl:panel", "Control panels"),
        ("site:{target} inurl:cpanel", "cPanel access"),
    ],
    "config": [
        ("site:{target} inurl:config", "Config endpoints"),
        ("site:{target} inurl:wp-config", "WordPress config"),
        ("site:{target} inurl:.git", "Exposed git directories"),
        ('site:{target} (intitle:"Index of" OR intext:"parent directory")',
         "Open directory listings (Index of / parent directory)"),
        ('site:{target} intitle:"Apache Status"', "Apache status pages"),
        ("site:{target} inurl:phpinfo", "phpinfo pages"),
    ],
    "cameras": [
        ("inurl:view/index.shtml", "Network camera viewers"),
        ("inurl:ViewerFrame?Mode=", "Axis camera viewers"),
        ('intitle:"webcam"', "Generic webcams"),
        ('intitle:"Network Camera"', "Network cameras"),
    ],
    "databases": [
        ("site:{target} inurl:phpmyadmin", "phpMyAdmin instances"),
        ("site:{target} inurl:adminer", "Adminer instances"),
        ('site:{target} intitle:"MongoDB"', "MongoDB interfaces"),
        ("site:{target} inurl:/_cat/indices", "Elasticsearch indices"),
    ],
    "email_harvest": [
        ('intext:"@{target}"', "Email addresses on the web"),
        ('(filetype:xls OR filetype:xlsx OR filetype:csv OR filetype:pdf OR filetype:docx) intext:"@{target}"',
         "Emails inside documents — one combined query"),
        ('site:linkedin.com "@{target}"', "LinkedIn email references"),
    ],
    "subdomains": [
        ("site:*.{target} -site:www.{target}", "Subdomains excluding www"),
    ],
    "vulnerabilities": [
        ('site:{target} (intitle:"exception" OR intitle:"failure" OR intitle:"server at" OR inurl:exception OR "database error" OR "SQL syntax" OR "undefined index" OR "unhandled exception" OR "stack trace")',
         "Server errors / stack traces / exceptions — one combined query"),
        ('intext:"Warning: mysql" site:{target}', "MySQL warnings"),
        ('intext:"Fatal error" site:{target}', "Fatal PHP errors"),
        ('intitle:"phpinfo()" site:{target}', "phpinfo disclosures"),
    ],
    "social": [
        ('site:linkedin.com "{company}"', "LinkedIn presence"),
        ('site:twitter.com "{company}"', "Twitter/X presence"),
        ('site:github.com "{company}"', "GitHub presence"),
    ],

    # ── Attack surface / endpoints ───────────────────────────────────────────
    "php_params": [
        ("site:{target} ext:php inurl:?", "PHP pages that take query-string parameters"),
    ],
    "api": [
        ("site:{target} (inurl:api OR inurl:/rest OR inurl:/v1 OR inurl:/v2 OR inurl:/v3 OR inurl:graphql)",
         "REST / GraphQL API endpoints"),
    ],
    "api_docs": [
        ('site:{target} (inurl:apidocs OR inurl:api-docs OR inurl:swagger OR inurl:api-explorer OR inurl:redoc OR inurl:openapi OR intitle:"Swagger UI")',
         "Swagger / OpenAPI / Redoc documentation"),
    ],
    "inurl_keywords": [
        ("site:{target} (inurl:conf OR inurl:env OR inurl:cgi OR inurl:bin OR inurl:etc OR inurl:root OR inurl:sql OR inurl:backup OR inurl:admin OR inurl:php)",
         "High-signal path keywords (conf/env/sql/backup/admin…)"),
    ],
    "test_envs": [
        ("site:{target} (inurl:test OR inurl:dev OR inurl:staging OR inurl:sandbox OR inurl:debug OR inurl:temp OR inurl:internal OR inurl:demo OR inurl:uat OR inurl:qa)",
         "Non-production / staging / debug environments"),
    ],
    "file_upload": [
        ('site:{target} (intext:"choose file" OR intitle:"file upload" OR inurl:upload OR inurl:fileupload)',
         "File-upload endpoints"),
    ],

    # ── Parameter-based vuln classes ─────────────────────────────────────────
    # `inurl:&` requires a query string (often multi-param); narrows to live,
    # parameterised URLs — the classic bug-bounty parameter-hunting pattern.
    "params_sqli": [
        ("site:{target} (inurl:id= OR inurl:pid= OR inurl:category= OR inurl:cat= OR inurl:action= OR inurl:sid= OR inurl:dir=) inurl:&",
         "id / category params often vulnerable to SQL injection"),
    ],
    "params_xss": [
        ("site:{target} (inurl:q= OR inurl:s= OR inurl:search= OR inurl:query= OR inurl:keyword= OR inurl:lang=) inurl:&",
         "Reflected-input params often vulnerable to XSS"),
    ],
    "params_redirect": [
        ("site:{target} (inurl:url= OR inurl:return= OR inurl:next= OR inurl:redirect= OR inurl:redir= OR inurl:ret= OR inurl:r2= OR inurl:page=) inurl:& inurl:http",
         "Redirect params often vulnerable to open redirect"),
    ],
    "params_ssrf": [
        ("site:{target} (inurl:url= OR inurl:path= OR inurl:dest= OR inurl:html= OR inurl:data= OR inurl:domain= OR inurl:page=) inurl:& inurl:http",
         "URL-valued params often vulnerable to SSRF"),
    ],
    "params_lfi": [
        ("site:{target} (inurl:include OR inurl:dir OR inurl:detail= OR inurl:file= OR inurl:folder= OR inurl:inc= OR inurl:locate= OR inurl:doc= OR inurl:conf=) inurl:&",
         "Path / file params often vulnerable to LFI / path traversal"),
    ],
    "params_rce": [
        ("site:{target} (inurl:cmd OR inurl:exec= OR inurl:query= OR inurl:code= OR inurl:do= OR inurl:run= OR inurl:read= OR inurl:ping=) inurl:&",
         "Command-style params often vulnerable to RCE / command injection"),
    ],
    "params_sensitive": [
        ("site:{target} (inurl:email= OR inurl:phone= OR inurl:name= OR inurl:user=) inurl:&",
         "Params leaking PII (email / phone / name / user)"),
    ],

    # ── Technology-specific ──────────────────────────────────────────────────
    "aem": [
        ("site:{target} (inurl:/content/usergenerated OR inurl:/content/dam OR inurl:/jcr:content OR inurl:/libs/granite OR inurl:/etc/clientlibs OR inurl:/content/geometrixx OR inurl:/bin/wcm OR inurl:/crx/de)",
         "Adobe Experience Manager exposed paths / dispatcher bypass"),
    ],

    # ── Off-site / third-party recon (the target domain as a search string) ──
    "code_leaks": [
        ('site:pastebin.com "{target}"', "Pastebin mentions"),
        ('site:pastebin.com "{target}" (password OR passwd OR credentials OR login OR apikey)',
         "Pastebin leaks mentioning the target alongside credentials"),
        ('(site:jsfiddle.net OR site:codepen.io OR site:codebeautify.org OR site:jsbin.com) "{target}"',
         "Code-playground leaks"),
        ('(site:gist.github.com OR site:gitlab.com OR site:bitbucket.org) "{target}"',
         "Public repo / gist mentions"),
    ],
    "cloud_storage": [
        ('(site:s3.amazonaws.com OR site:s3-external-1.amazonaws.com OR site:s3.dualstack.us-east-1.amazonaws.com OR site:digitaloceanspaces.com) "{target}"',
         "AWS S3 / DigitalOcean Spaces buckets"),
        ('(site:blob.core.windows.net OR site:dev.azure.com OR site:googleapis.com OR site:storage.googleapis.com) "{target}"',
         "Azure Blob / Azure DevOps / Google Cloud Storage"),
        ('(site:sharepoint.com OR site:onedrive.live.com OR site:drive.google.com OR site:docs.google.com OR site:dropbox.com) "{target}"',
         "SharePoint / OneDrive / Google Drive / Dropbox"),
    ],
    "artifacts": [
        ('site:jfrog.io "{target}"', "JFrog Artifactory artifacts"),
        ('site:firebaseio.com "{target}"', "Firebase realtime databases"),
        ('site:dev.azure.com "{target}"', "Azure DevOps projects"),
    ],
    "disclosures": [
        ('site:openbugbounty.org inurl:reports intext:"{target}"',
         "Disclosed XSS / open-redirect reports (Open Bug Bounty)"),
        ('site:groups.google.com "{target}"', "Google Groups mentions"),
        ("site:{target} inurl:security.txt", "Target's security.txt / vulnerability-disclosure policy"),
    ],
}


def _search_url(query: str) -> str:
    return f"https://www.google.com/search?q={urllib.parse.quote(query)}"


# ── Finding classification (used by the AI judge/verifier + report grouping) ──
DORK_FINDING_CATEGORIES = ("login_portal", "document", "other")
DORK_SEVERITIES = ("critical", "high", "medium", "low", "info")


def infer_category(title: str = "", link: str = "") -> str:
    """Heuristic fallback when the AI did not supply a category (or for old data)."""
    blob = f"{title} {link}".lower()
    login_markers = ("login", "signin", "sign-in", "sign_in", "logon", "/admin",
                     "wp-admin", "wp-login", "/sso", "/auth", "/oauth", "dashboard",
                     "portal", "/account", "owa", "citrix")
    if any(m in blob for m in login_markers):
        return "login_portal"
    return "document"


def normalize_category(value, title: str = "", link: str = "") -> str:
    """Coerce an AI-supplied category into the allowed set; infer if missing/invalid."""
    v = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    if v in DORK_FINDING_CATEGORIES:
        return v
    return infer_category(title, link)


def normalize_severity(value) -> str:
    """Coerce an AI-supplied severity into the allowed set; default to 'info'."""
    v = str(value or "").strip().lower()
    return v if v in DORK_SEVERITIES else "info"


def generate_dorks(target: str, categories: list[str]) -> list[dict]:
    """Generate Google dork queries for a target across the given categories.

    If categories is empty or None, all categories are generated.
    """
    target = (target or "").strip()
    company = _company(target)

    if not categories:
        categories = list(DORK_CATEGORIES.keys())

    dorks: list[dict] = []
    for category in categories:
        templates = DORK_CATEGORIES.get(category)
        if not templates:
            continue
        for template, description in templates:
            query = template.format(target=target, company=company)
            dorks.append(
                {
                    "category": category,
                    "query": query,
                    "description": description,
                    "search_url": _search_url(query),
                }
            )
    return dorks
