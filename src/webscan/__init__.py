"""Native web-app security scanners.

Lightweight, dependency-free (curl/jq-equivalent) checks reimplemented from
leebaird/discover's DEV menu so the L3 autopilot can run them as staged tools:
WAF detection, API/GraphQL discovery, and JWT/OAuth auditing. All reuse
``src.osint.http_client`` for polite, UA-rotated outbound HTTP.
"""
