"""Host-identity de-duplication — the "scan once" multiplier.

On real scopes, wildcards and shared CDNs mean dozens of subdomains resolve to the same IP
and serve the *identical* app. Running the loud stages against each is wasted traffic. This
groups nodes by identity — the batched probe's favicon hash is the strongest signal (a given
app serves a fixed favicon), backed by resolved IP and page title — so the funnel can present
one representative row per cluster and scan the loud stages once per cluster instead of once
per host. Pure: nodes in → cluster stamps out; no I/O.
"""
from __future__ import annotations

import re


def _norm_title(t) -> str:
    return re.sub(r"\s+", " ", str(t or "").strip().lower())[:80]


def cluster_key(data: dict) -> str | None:
    """Identity key for a probed host. Favicon hash on the same IP = same app (strongest);
    else fall back to (IP, normalized title). None when there isn't enough signal to cluster
    confidently — such a host is left standalone rather than wrongly merged."""
    fav = str(data.get("favicon_hash") or "").strip()
    ip = str(data.get("ip") or "").strip()
    title = _norm_title(data.get("title"))
    if fav and ip:
        return f"fav:{fav}|{ip}"
    if fav:
        return f"fav:{fav}"
    if ip and title:
        return f"it:{ip}|{title}"
    return None


def compute_clusters(nodes) -> dict[str, list[str]]:
    """Group node values by identity key, returning {representative: [members...]} for every
    cluster of MORE than one host. Representative = the alphabetically-first member (stable,
    and tends to prefer the shorter/apex-like name). Singletons are omitted."""
    groups: dict[str, list[str]] = {}
    for n in nodes:
        key = cluster_key(n.data)
        if key:
            groups.setdefault(key, []).append(n.value)
    clusters: dict[str, list[str]] = {}
    for members in groups.values():
        if len(members) > 1:
            members = sorted(members)
            clusters[members[0]] = members
    return clusters


def apply_clusters(funnel) -> int:
    """Stamp cluster membership onto the funnel's alive nodes (re-runnable — clears prior
    stamps first). The representative gets `cluster_size`; each duplicate gets `duplicate_of`
    = the representative's value. Returns how many hosts were folded away as duplicates."""
    alive = funnel.alive_nodes()
    for n in alive:
        n.data.pop("duplicate_of", None)
        n.data.pop("cluster_size", None)
    folded = 0
    for rep, members in compute_clusters(alive).items():
        funnel.nodes[rep].data["cluster_size"] = len(members)
        for m in members:
            if m != rep:
                funnel.nodes[m].data["duplicate_of"] = rep
                folded += 1
    return folded
