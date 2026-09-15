"""CP degrade-stub for HC's ``src.api.routes.dns_map``.

``report_full`` imports ``_dns_map_svg`` at module load and calls it as
``dns_map, dns_map_n = _dns_map_svg(a)`` — i.e. it unpacks a ``(svg, count)``
tuple (HC's real signature is ``_dns_map_svg(a: dict) -> tuple[str, int]``). The
DNS-map render depends on resolved passive-recon graph data the Command Post does
not hold in Tier-1, so this returns an empty map ``("", 0)`` and the caller drops
the DNS Map section.
"""
from __future__ import annotations


def _dns_map_svg(a: dict) -> tuple[str, int]:
    """Empty DNS-map SVG for Tier-1 (no aggregated recon graph on the CP). Returns
    ``("", 0)`` so the DNS Map section renders nothing and is dropped."""
    return ("", 0)
