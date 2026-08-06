"""In-memory attack-path analysis for BloodHound data — the "cheap win".

The per-node scorers in `bloodhound.py` judge each object in isolation. They miss
BloodHound's whole point: the *relationships*. The exported JSON already carries
every control edge (ACEs), group membership, and local-admin grant — BloodHound
itself just loads these same files into Neo4j. So here we build those edges into a
directed graph where `u -> v` means "owning u lets you take over v", then run a
single reverse multi-source BFS from the high-value (Tier-0) nodes to find, for
every node, the shortest path it has *to* a high-value target. Nodes on a short
path are stepping stones: we boost their score and spell out the path.

This is deterministic graph traversal (no Neo4j, no LLM) — the same shape the
planned BloodHound MCP would later do against a real Neo4j container.
"""
from __future__ import annotations

from collections import defaultdict, deque

from src.parsers.common import Target
from src.parsers.bloodhound import PRIVILEGED_GROUPS, _high_value

# How far out to enrich existing targets, and how far to *create* new stepping-stone
# targets (tighter, so a big domain doesn't flood the list with distant nodes).
MAX_HOPS = 4
CREATE_MAX_HOPS = 2

# Distance → (score weight, severity) for the attack-path reason.
_PATH_WEIGHT = {1: (30, "critical"), 2: (20, "high"), 3: (12, "medium"), 4: (8, "medium")}

# ACE RightNames that confer attacker control over the target object.
_CONTROL_RIGHTS = {
    "genericall", "genericwrite", "writedacl", "writeowner", "owns", "writeownerraw",
    "addmember", "addmembers", "forcechangepassword", "allextendedrights",
    "addkeycredentiallink", "addself", "writespn", "writeaccountrestrictions",
    "manageca", "managecertificates", "getchanges", "getchangesall",
    "getchangesinfilteredset", "dcsync", "synclapspassword", "readlapspassword",
    "readgmsapassword",
}

_CTYPE_TO_NODE = {"users": "user", "computers": "computer", "groups": "group", "domains": "domain"}

# Well-known SIDs that show up as ACE principals but aren't collected as nodes.
# A path from one of these to Tier 0 is a top-tier finding ("anyone can…").
_WELLKNOWN = {
    "S-1-1-0": "Everyone",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-7": "Anonymous",
    "S-1-5-32-545": "Users",
    "S-1-5-32-546": "Guests",
    "S-1-5-32-555": "Remote Desktop Users",
}


def _wellknown(sid: str) -> str | None:
    for k, v in _WELLKNOWN.items():
        if sid == k or sid.endswith("-" + k.split("-", 2)[-1]) and k.startswith("S-1-5-32"):
            return v
    return _WELLKNOWN.get(sid)


class Graph:
    def __init__(self) -> None:
        self.nodes: dict[str, dict] = {}
        self.adj: dict[str, list[tuple[str, str]]] = defaultdict(list)
        self._seen_edges: set[tuple[str, str, str]] = set()

    def add_node(self, sid: str, **meta) -> None:
        cur = self.nodes.get(sid)
        if cur is None:
            self.nodes[sid] = meta
        else:
            for k, v in meta.items():
                if v not in (None, ""):
                    cur[k] = v
            if meta.get("hv"):
                cur["hv"] = True

    def add_edge(self, u: str, v: str, label: str) -> None:
        if not u or not v or u == v:
            return
        key = (u, v, label)
        if key in self._seen_edges:
            return
        self._seen_edges.add(key)
        self.adj[u].append((v, label))


def _results(x) -> list:
    """LocalAdmins/AllowedToAct are either a bare list (legacy) or {Results:[…]} (CE)."""
    if isinstance(x, dict):
        return x.get("Results") or []
    return x if isinstance(x, list) else []


def _members(x) -> list[str]:
    """SIDs from a list of {ObjectIdentifier|MemberId} member dicts (or bare strings)."""
    out: list[str] = []
    for m in x or []:
        if isinstance(m, dict):
            sid = m.get("ObjectIdentifier") or m.get("MemberId") or m.get("PrincipalSID")
            if sid:
                out.append(str(sid))
        elif isinstance(m, str):
            out.append(m)
    return out


def _is_hv(ctype: str, props: dict, node: dict, name: str) -> bool:
    if ctype == "domains":
        return True
    if _high_value(props, node):
        return True
    if ctype == "groups" and name.split("@")[0].lower() in PRIVILEGED_GROUPS:
        return True
    return False


def ingest_bloodhound(parsed: dict, g: Graph) -> None:
    """Fold one BloodHound collection file's nodes + edges into the graph."""
    from src.parsers.common import prop  # local import keeps module import order simple

    meta = parsed.get("meta") or {}
    ctype = str(meta.get("type", "")).lower()
    ntype = _CTYPE_TO_NODE.get(ctype)
    if ntype is None and ctype not in ("gpos", "ous", "containers"):
        # Still ingest ACE edges from GPO/OU/container nodes if present below.
        pass
    for node in parsed.get("data") or []:
        if not isinstance(node, dict):
            continue
        sid = str(node.get("ObjectIdentifier") or "")
        if not sid:
            continue
        props = node.get("Properties") or {}
        name = str(prop(props, "name") or prop(props, "samaccountname") or sid)
        if ntype:
            g.add_node(sid, name=name, type=ntype, domain=str(prop(props, "domain", "")),
                       enabled=bool(prop(props, "enabled", True)),
                       hv=_is_hv(ctype, props, node, name))

        # Inbound ACEs: each principal controls THIS node.
        for ace in node.get("Aces") or []:
            if not isinstance(ace, dict):
                continue
            p = str(ace.get("PrincipalSID") or "")
            r = str(ace.get("RightName") or ace.get("Right") or "").lower()
            if p and r in _CONTROL_RIGHTS:
                g.add_edge(p, sid, _RIGHT_LABEL.get(r, r))

        # Group membership: member -> group (inherits the group's rights).
        if ctype == "groups":
            for m in _members(node.get("Members")):
                g.add_edge(m, sid, "MemberOf")
        pg = str(node.get("PrimaryGroupSID") or "")
        if pg:
            g.add_edge(sid, pg, "MemberOf")

        # Local admin / RBCD / constrained delegation grants.
        for p in _members(_results(node.get("LocalAdmins"))):
            g.add_edge(p, sid, "AdminTo")
        for p in _members(_results(node.get("AllowedToAct"))):
            g.add_edge(p, sid, "AllowedToAct")
        for tgt in _members(_results(node.get("AllowedToDelegate"))):
            g.add_edge(sid, tgt, "AllowedToDelegate")


# Pretty labels for the common rights (others fall back to the raw lowercase name).
_RIGHT_LABEL = {
    "genericall": "GenericAll", "genericwrite": "GenericWrite", "writedacl": "WriteDacl",
    "writeowner": "WriteOwner", "owns": "Owns", "addmember": "AddMember",
    "forcechangepassword": "ForceChangePassword", "allextendedrights": "AllExtendedRights",
    "addkeycredentiallink": "AddKeyCredentialLink", "getchanges": "GetChanges",
    "getchangesall": "GetChangesAll", "dcsync": "DCSync", "writespn": "WriteSPN",
}


def _name(g: Graph, sid: str) -> str:
    m = g.nodes.get(sid)
    if m and m.get("name"):
        return str(m["name"])
    return _wellknown(sid) or sid


def _format_chain(g: Graph, chain: list[tuple[str, str, str]]) -> str:
    if not chain:
        return ""
    out = _name(g, chain[0][0])
    for _cur, label, nxt in chain:
        out += f" ={label}=> {_name(g, nxt)}"
    return out


def annotate_paths(g: Graph, targets: list[Target]) -> int:
    """Boost + explain targets that sit on a short control path to a Tier-0 node.

    Returns the number of attack-path findings added. Targets are matched/created
    by node SID, so this must run BEFORE the name-based merge.
    """
    high_value = [sid for sid, m in g.nodes.items() if m.get("hv")]
    if not high_value or not g.adj:
        return 0

    # Reverse edges so a BFS from the Tier-0 set walks *backwards* along control.
    radj: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for u, edges in g.adj.items():
        for v, label in edges:
            radj[v].append((u, label))

    dist: dict[str, int] = dict.fromkeys(high_value, 0)
    fwd: dict[str, tuple[str, str]] = {}   # sid -> (next hop toward Tier 0, edge label)
    dq: deque[str] = deque(high_value)
    while dq:
        v = dq.popleft()
        if dist[v] >= MAX_HOPS:
            continue
        for u, label in radj.get(v, ()):  # u -> v in the real graph
            if u not in dist:
                dist[u] = dist[v] + 1
                fwd[u] = (v, label)
                dq.append(u)

    by_id: dict[str, Target] = {}
    for t in targets:
        if t.node_id and t.node_id not in by_id:
            by_id[t.node_id] = t

    added = 0
    for sid, d in dist.items():
        if d == 0:
            continue  # the Tier-0 target itself
        # Reconstruct sid → … → high-value.
        chain: list[tuple[str, str, str]] = []
        cur, hops = sid, 0
        while cur in fwd and hops <= MAX_HOPS:
            nxt, label = fwd[cur]
            chain.append((cur, label, nxt))
            cur, hops = nxt, hops + 1
        hv_name = _name(g, cur)
        weight, sev = _PATH_WEIGHT.get(d, (8, "medium"))

        t = by_id.get(sid)
        if t is None:
            if d > CREATE_MAX_HOPS:
                continue  # don't flood the list with distant, otherwise-unflagged nodes
            m = g.nodes.get(sid)
            wk = _wellknown(sid)
            if m:
                t = Target(str(m.get("name") or sid), str(m.get("type") or "node"),
                           str(m.get("domain") or ""), bool(m.get("enabled", True)), node_id=sid)
            elif wk:
                t = Target(wk, "group", "", True, node_id=sid)
            else:
                continue
            targets.append(t)
            by_id[sid] = t

        t.add(f"Attack path — {d} hop(s) to high-value target {hv_name}: {_format_chain(g, chain)}",
              weight, sev)
        t.tag("attack-path")
        if d == 1:
            t.tag("quick-win")
        added += 1
    return added
