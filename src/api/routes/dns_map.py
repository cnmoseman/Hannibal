"""DNS map SVG rendering (DNSDumpster-style) for the OSINT report — extracted from
osint.py. Pure SVG generation; the only external dependency is the shared HTML-escape
helper. All other helpers used here are local closures.
"""
from __future__ import annotations


from src.api.routes.report_common import _esc


_ASN_PALETTE = ["var(--bronze)", "var(--blue)", "var(--green)", "var(--yellow)", "var(--red)", "var(--bronze-bright)"]

# High safety bounds so the map can show ALL resolving subdomains (scan + imported), not a
# legibility-trimmed subset. The SVG scrolls; these only guard against pathological sizes.
_MAX_HOSTS = 5000
_MAX_IPS = 1000


def _dns_map_from_graph(g: dict) -> tuple[str, int]:
    """DNSDumpster-style DNS map from the resolved graph: apex domain → category
    nodes (DNS / MX / Host) → host boxes colour-coded by record type → IP boxes
    grouped into ASN/provider containers. Orthogonal connectors; PTR names float
    on the host→IP links."""
    apex = g.get("apex", "domain")
    all_nodes = g.get("nodes") or []
    ip_info = g.get("ips") or {}

    # dnsdumpster is IP-centric: drop subdomains that never resolved (cert-transparency
    # / reverse-PTR noise). Keeps older graphs that stored unresolved hosts clean too.
    all_nodes = [n for n in all_nodes if n.get("kind") != "sub" or n.get("ips")]

    def _esc_(s):
        return _esc(str(s))

    def trunc(s, n):
        s = str(s)
        return s if len(s) <= n else s[: n - 1] + "…"

    # Rank every IP by its provider (ASN/org), providers in first-seen order. Used to
    # order the host rows so hosts that share a provider/IP cluster together and sit
    # next to that provider's IP group — connectors then run in near-parallel bundles
    # instead of crisscrossing the whole channel.
    prov_of: dict[str, str] = {}
    for n in all_nodes:
        for ip in (n.get("ips") or []):
            info = ip_info.get(ip, {})
            prov_of[ip] = (f"{info.get('asn', '')} {info.get('org', '')}".strip() or "Unknown provider")
    prov_order: list[str] = []
    for n in all_nodes:
        for ip in (n.get("ips") or []):
            if prov_of[ip] not in prov_order:
                prov_order.append(prov_of[ip])
    ip_rank: dict[str, int] = {}
    for gl in prov_order:
        for ip in sorted(ip for ip, p in prov_of.items() if p == gl):
            ip_rank[ip] = len(ip_rank)

    def _host_key(n: dict) -> int:
        return min((ip_rank.get(ip, 10 ** 6) for ip in (n.get("ips") or [])), default=10 ** 6)

    # Partition hosts into the three DNSDumpster categories.
    ns_nodes = sorted((n for n in all_nodes if n.get("kind") == "ns"), key=lambda n: (_host_key(n), n.get("host", "")))
    mx_nodes = sorted((n for n in all_nodes if n.get("kind") == "mx"), key=lambda n: (_host_key(n), n.get("host", "")))
    apex_node = next((n for n in all_nodes if n.get("kind") == "apex"), None)
    sub_nodes = sorted((n for n in all_nodes if n.get("kind") == "sub"), key=lambda n: (_host_key(n), n.get("host", "")))
    host_nodes = ([apex_node] if apex_node else []) + sub_nodes

    cats: list[tuple[str, list]] = []
    if ns_nodes:
        cats.append(("DNS", ns_nodes))
    if mx_nodes:
        cats.append(("MX", mx_nodes))
    if host_nodes:
        cats.append(("Host", host_nodes))
    if not cats:
        return ("", 0)

    # Flatten host rows in category order. Every resolving host is included (the cap is a
    # high safety bound, not a legibility limit) so all subdomains — scan + imported — that
    # resolve to an IP appear on the map. Track each category's contiguous row range.
    rows: list[dict] = []
    cat_ranges: list[tuple[str, int, int]] = []
    for label, members in cats:
        start = len(rows)
        for n in members:
            if len(rows) >= _MAX_HOSTS:
                break
            rows.append(n)
        if len(rows) > start:
            cat_ranges.append((label, start, len(rows)))
    if not rows:
        return ("", 0)

    # Unique IPs in row order, grouped by provider (ASN + org).
    seen_ip: list[str] = []
    for n in rows:
        for ip in (n.get("ips") or []):
            if ip not in seen_ip and len(seen_ip) < _MAX_IPS:
                seen_ip.append(ip)
    groups: dict[str, list[str]] = {}
    for ip in seen_ip:
        info = ip_info.get(ip, {})
        asn, org = info.get("asn") or "", info.get("org") or ""
        glabel = (f"{asn} {org}".strip() if (asn or org) else "Unknown provider")
        groups.setdefault(glabel, []).append(ip)

    # Each host that links to an IP gets its OWN vertical lane in the host→IP channel
    # so the connectors never overlap into one ambiguous line — every path is a clean,
    # separately traceable line. lane_pos[i] = this host's column index among linked ones.
    _ip_set = set(seen_ip)
    linked_rows = [i for i, n in enumerate(rows)
                   if any(ip in _ip_set for ip in (n.get("ips") or []))]
    lane_pos = {i: k for k, i in enumerate(linked_rows)}

    # ── Geometry ───────────────────────────────────────────────────────────────
    # Column widths + x-offsets adapt to the longest label in each column so NO
    # text is ever truncated; the SVG simply grows wider (its container scrolls).
    TOP = 42
    HR, HOST_H = 38, 26
    IP_W, IP_H, IP_GAP = 150, 38, 8
    GPAD, GLABEL_H, GROUP_GAP = 10, 18, 18
    CAT_R, ROOT_H = 22, 34

    def _tw(s, fs):  # monospace text-width estimate (0.62em/char, generous → no clip)
        return int(len(str(s)) * fs * 0.62)

    maxhost = max((len(n.get("host", "")) for n in rows), default=8)
    maxptr = max((len(ip_info.get(ip, {}).get("ptr", "")) for ip in seen_ip), default=0)
    maxprov = max((len(g) for g in groups), default=8)

    ROOT_W = max(110, _tw(apex, 11) + 22)
    HOST_W = max(190, 26 + _tw("x" * maxhost, 10) + 16)          # tag offset + host + pad
    GROUP_W = max(IP_W + 2 * GPAD, _tw("x" * maxprov, 8) + 16)   # fit provider/ASN label
    ptr_w = (_tw("x" * maxptr, 8) + 12) if maxptr else 0         # room for PTR labels
    LANE_STEP = 14                                                # x-gap between host→IP lanes
    # Channel between the host column and the IP column: wide enough for the PTR
    # labels AND one dedicated lane per linked host (+ generous margins) so the
    # connectors are clearly separated, never touching.
    HOST_IP_GAP = max(120, ptr_w + 48, len(linked_rows) * LANE_STEP + 40)
    X_ROOT = 16
    X_CAT = X_ROOT + ROOT_W + 90
    X_HOST = X_CAT + CAT_R + 66
    X_IPG = X_HOST + HOST_W + HOST_IP_GAP
    X_IP = X_IPG + GPAD

    # Host column y-centres.
    host_stack = len(rows) * HR

    # Crossing reduction: order the IP groups (and IPs within them) by the mean row
    # of the hosts that connect to them (barycenter heuristic). This lines targets up
    # with their sources so connectors run roughly parallel instead of crisscrossing.
    bary: dict[str, float] = {}
    for ip in seen_ip:
        hs = [i for i, n in enumerate(rows) if ip in (n.get("ips") or [])]
        bary[ip] = (sum(hs) / len(hs)) if hs else len(rows)
    for ips in groups.values():
        ips.sort(key=lambda ip: bary[ip])
    ordered_groups = sorted(
        groups.items(), key=lambda kv: sum(bary[i] for i in kv[1]) / len(kv[1]))

    # IP group layout — stack containers, remember each IP's y-centre + box top.
    ip_y: dict[str, float] = {}
    group_layout: list[dict] = []  # {label, top, h, ips:[(ip,ycenter)]}
    cursor = 0.0
    for glabel, ips in ordered_groups:
        gh = GLABEL_H + len(ips) * IP_H + (len(ips) - 1) * IP_GAP + 2 * GPAD
        members = []
        for k, ip in enumerate(ips):
            yc = cursor + GPAD + k * (IP_H + IP_GAP) + IP_H / 2
            members.append((ip, yc))
        group_layout.append({"label": glabel, "top": cursor, "h": gh, "ips": members})
        cursor += gh + GROUP_GAP
    ip_stack = max(0.0, cursor - GROUP_GAP)

    content_h = max(host_stack, ip_stack, HR)
    height = TOP + content_h + 16
    width = X_IPG + GROUP_W + 16
    host_off = TOP + (content_h - host_stack) / 2
    ip_off = TOP + (content_h - ip_stack) / 2

    def y_host(i):
        return host_off + i * HR + HR / 2

    # IP y-centres were computed relative to the IP-stack origin; shift to absolute.
    for gl in group_layout:
        for ip, yc in gl["ips"]:
            ip_y[ip] = ip_off + yc

    cat_y: dict[str, float] = {}
    for label, s, e in cat_ranges:
        cat_y[label] = (y_host(s) + y_host(e - 1)) / 2
    root_y = sum(cat_y.values()) / len(cat_y) if cat_y else TOP + content_h / 2

    p: list[str] = [
        f"<svg viewBox='0 0 {width:.0f} {height:.0f}' width='100%' "
        f"style='max-width:{width:.0f}px;font-family:var(--mono)' xmlns='http://www.w3.org/2000/svg'>"
    ]

    def elbow(x1, y1, x2, y2, stroke, op, mx=None):
        if mx is None:
            mx = (x1 + x2) / 2
        p.append(f"<path d='M{x1:.0f},{y1:.0f} H{mx:.0f} V{y2:.0f} H{x2:.0f}' "
                 f"fill='none' stroke='{stroke}' stroke-width='1' opacity='{op}'/>")

    # ── Edges (under everything) ─────────────────────────────────────────────
    root_x2 = X_ROOT + ROOT_W
    host_x2 = X_HOST + HOST_W
    # root → category circles
    for label in cat_y:
        elbow(root_x2, root_y, X_CAT - CAT_R, cat_y[label], "var(--border)", 0.9)
    # category → host boxes
    for label, s, e in cat_ranges:
        for i in range(s, e):
            elbow(X_CAT + CAT_R, cat_y[label], X_HOST, y_host(i), "var(--border)", 0.7)
    # host → IP boxes — each linked host turns at its own lane x so no two paths
    # share a vertical segment (clean, separately traceable lines).
    for i, n in enumerate(rows):
        lane_x = host_x2 + 20 + lane_pos.get(i, 0) * LANE_STEP
        for ip in (n.get("ips") or []):
            if ip in ip_y:
                elbow(host_x2, y_host(i), X_IP, ip_y[ip], "var(--bronze)", 0.5, mx=lane_x)

    # ── Column headers ───────────────────────────────────────────────────────
    for x, label in [(X_ROOT, "DOMAIN"), (X_CAT - CAT_R, "RECORDS"),
                     (X_HOST, "HOSTS"), (X_IPG, "IP · PROVIDER (ASN)")]:
        p.append(f"<text x='{x:.0f}' y='22' font-size='9' fill='var(--muted)'>{label}</text>")

    # ── Root (apex) node ─────────────────────────────────────────────────────
    p.append(f"<rect x='{X_ROOT}' y='{root_y-ROOT_H/2:.0f}' width='{ROOT_W}' height='{ROOT_H}' rx='6' "
             f"fill='var(--surface)' stroke='var(--bronze)' stroke-width='1.5'/>")
    p.append(f"<text x='{X_ROOT+ROOT_W/2:.0f}' y='{root_y+4:.0f}' text-anchor='middle' font-size='11' "
             f"font-weight='600' fill='var(--bronze-bright)'>{_esc_(apex)}</text>")

    # ── Category circles ─────────────────────────────────────────────────────
    for label in cat_y:
        cy = cat_y[label]
        p.append(f"<circle cx='{X_CAT}' cy='{cy:.0f}' r='{CAT_R}' fill='var(--panel)' "
                 f"stroke='var(--border)' stroke-width='1.2'/>")
        p.append(f"<text x='{X_CAT}' y='{cy+3:.0f}' text-anchor='middle' font-size='9' "
                 f"fill='var(--text)'>{_esc_(label)}</text>")

    # ── Host boxes (colour-coded by record type) ─────────────────────────────
    kstroke = {"ns": "var(--muted)", "mx": "var(--blue)", "sub": "var(--green)", "apex": "var(--bronze)"}
    ktag = {"ns": "NS", "mx": "MX", "sub": "A", "apex": "A"}
    for i, n in enumerate(rows):
        yr, kind = y_host(i), n.get("kind", "sub")
        stroke = kstroke.get(kind, "var(--green)")
        host = n.get("host", "")
        # data-host / data-y let the in-report search highlight + scroll to a host.
        p.append(f"<g class='dm-host' data-host='{_esc_(host)}' data-y='{yr:.0f}'>")
        p.append(f"<rect x='{X_HOST}' y='{yr-HOST_H/2:.0f}' width='{HOST_W}' height='{HOST_H}' rx='4' "
                 f"fill='var(--surface)' stroke='{stroke}' stroke-width='1.3'/>")
        p.append(f"<text x='{X_HOST+8}' y='{yr+3:.0f}' font-size='8' fill='{stroke}'>{ktag.get(kind,'A')}</text>")
        p.append(f"<text x='{X_HOST+26}' y='{yr+3:.0f}' font-size='10' fill='var(--text)'>"
                 f"{_esc_(host)}</text>")
        p.append("</g>")

    # ── IP group containers + IP boxes ───────────────────────────────────────
    for gl in group_layout:
        gtop = ip_off + gl["top"]
        p.append(f"<rect x='{X_IPG}' y='{gtop:.0f}' width='{GROUP_W}' height='{gl['h']:.0f}' rx='8' "
                 f"fill='none' stroke='var(--border)' stroke-width='1'/>")
        for ip, yc in gl["ips"]:
            yi = ip_off + yc
            info = ip_info.get(ip, {})
            ptr, net = info.get("ptr", ""), info.get("prefix", "")
            p.append(f"<g><title>{_esc_(ptr or ip)}</title>")
            p.append(f"<rect x='{X_IP}' y='{yi-IP_H/2:.0f}' width='{IP_W}' height='{IP_H}' rx='4' "
                     f"fill='var(--surface)' stroke='var(--blue)' stroke-width='1.2'/>")
            p.append(f"<text x='{X_IP+IP_W/2:.0f}' y='{yi-3:.0f}' text-anchor='middle' font-size='10' "
                     f"font-weight='600' fill='var(--blue)'>{_esc_(ip)}</text>")
            p.append(f"<text x='{X_IP+IP_W/2:.0f}' y='{yi+10:.0f}' text-anchor='middle' font-size='8' "
                     f"fill='var(--muted)'>net: {_esc_(net or 'None')}</text>")
            p.append("</g>")
            if ptr:
                p.append(f"<text x='{X_IPG-8:.0f}' y='{yi+3:.0f}' text-anchor='end' font-size='8' "
                         f"fill='var(--muted)' opacity='0.7'>{_esc_(ptr)}</text>")
        # ASN / provider label along the bottom of the container.
        p.append(f"<text x='{X_IPG+GROUP_W/2:.0f}' y='{gtop+gl['h']-6:.0f}' text-anchor='middle' "
                 f"font-size='8' fill='var(--muted)'>{_esc_(gl['label'])}</text>")

    p.append("</svg>")
    return (_dnsmap_nav_html("".join(p), len(rows)), len(rows) + len(seen_ip) + 1)


# ── In-report navigation for a large DNS map (search + zoom + scroll viewport) ─────
_DNSMAP_NAV_CSS = (
    "<style>"
    ".dm-vp{max-height:640px;overflow:auto;border:1px solid var(--border);border-radius:6px}"
    "@media print{.dm-vp{max-height:none;overflow:visible;border:none}.dm-ctrl{display:none !important}}"
    ".dm-host.dm-hit rect{stroke:var(--yellow) !important;stroke-width:3px !important}"
    ".dm-ctrl input,.dm-ctrl button{font-family:var(--mono);font-size:12px;background:var(--surface);"
    "color:var(--text);border:1px solid var(--border);border-radius:4px}"
    ".dm-ctrl button{cursor:pointer;padding:3px 9px}.dm-ctrl input{padding:4px 8px}"
    "</style>"
)

_DNSMAP_NAV_JS = """<script>
(function(){
  function svgOf(id){var z=document.getElementById(id+'-z');return z?z.querySelector('svg'):null;}
  window.dmZoom=function(id,dir){var svg=svgOf(id);
    if(!svg||!svg.viewBox||!svg.viewBox.baseVal)return;
    var vb=svg.viewBox.baseVal,w=vb.width,h=vb.height;
    var m=window.__dmS||(window.__dmS={});var s=m[id]||1;
    s=dir===0?1:Math.min(8,Math.max(0.1,s*(dir>0?1.3:0.77)));m[id]=Math.round(s*100)/100;
    svg.style.maxWidth='none';svg.style.width=(w*m[id])+'px';svg.style.height=(h*m[id])+'px';
    var lbl=document.getElementById(id+'-z-lbl');if(lbl)lbl.textContent=Math.round(m[id]*100)+'%';};
  window.dmFind=function(id,q){var vp=document.getElementById(id+'-vp');if(!vp)return;
    q=(q||'').trim().toLowerCase();var hosts=vp.querySelectorAll('.dm-host');var first=null,c=0;
    hosts.forEach(function(g){var h=(g.getAttribute('data-host')||'').toLowerCase();
      var hit=!!q&&h.indexOf(q)>=0;g.classList.toggle('dm-hit',hit);if(hit){c++;if(!first)first=g;}});
    var n=document.getElementById(id+'-n');if(n)n.textContent=q?(c+' match'+(c===1?'':'es')):'';
    if(first){var m=window.__dmS||{};var s=m[id]||1;
      var y=parseFloat(first.getAttribute('data-y')||'0')*s;
      vp.scrollTo({top:Math.max(0,y-80),behavior:'smooth'});}};
  try{window.dmZoom('dnsmap',0);}catch(e){}
})();
</script>"""


def _dnsmap_nav_html(svg: str, n_hosts: int) -> str:
    """Wrap a (possibly very tall) DNS-map SVG with an in-report controller: a host search
    that highlights + scrolls to matches, zoom in/out/fit, and a fixed-height scroll
    viewport. Self-contained inline CSS/JS so it works in the downloaded offline report."""
    uid = "dnsmap"
    ctrl = (
        "<div class='dm-ctrl' style='display:flex;gap:8px;align-items:center;"
        "margin-bottom:6px;flex-wrap:wrap'>"
        f"<input type='search' placeholder='Find host…' oninput=\"dmFind('{uid}',this.value)\" "
        "style='flex:1;min-width:170px'>"
        f"<button type='button' onclick=\"dmZoom('{uid}',-1)\" title='Zoom out'>−</button>"
        f"<span id='{uid}-z-lbl' class='dim' style='font-size:11px;min-width:38px;text-align:center'>100%</span>"
        f"<button type='button' onclick=\"dmZoom('{uid}',1)\" title='Zoom in'>+</button>"
        f"<button type='button' onclick=\"dmZoom('{uid}',0)\" title='Reset to 100%'>Fit</button>"
        f"<span class='dim' style='font-size:11px'>{n_hosts} hosts</span>"
        f"<span id='{uid}-n' class='dim' style='font-size:11px'></span></div>"
    )
    vp = (f"<div id='{uid}-vp' class='dm-vp'>"
          f"<div id='{uid}-z' style='transform-origin:0 0;width:max-content'>{svg}</div></div>")
    return _DNSMAP_NAV_CSS + ctrl + vp + _DNSMAP_NAV_JS


def _dns_map_svg(a: dict) -> tuple[str, int]:
    """Render the 'DNS map' SVG through the SINGLE builder `_dns_map_from_graph`, from the
    COMPLETE aggregated subdomain set (all sources, including imported) merged with the
    resolved dns_graph's IP/ASN/PTR enrichment — so EVERY subdomain that resolves to an IP
    appears on the map, not just those from one passive run."""
    g = _graph_from_aggregate(a)
    if not any(n["kind"] in ("ns", "mx") or (n["kind"] == "sub" and n["ips"])
               for n in g["nodes"]):
        return ("", 0)
    return _dns_map_from_graph(g)


def _graph_from_aggregate(a: dict) -> dict:
    """Build the {apex, nodes, ips} graph from the COMPLETE aggregate: every subdomain (all
    sources, including imported) with its IPs, plus NS/MX/apex and per-IP enrichment
    (ASN/PTR) taken from the resolved dns_graph when present. One merged source means every
    resolving subdomain reaches the builder; the builder drops only the unresolved ones."""
    subs = a.get("subs") or {}
    dns = a.get("dns") or {}
    dgraph = a.get("dns_graph") or {}
    ip_info = dgraph.get("ips") or {}
    gnodes = {n.get("host"): n for n in (dgraph.get("nodes") or []) if n.get("host")}

    def _clean(v: str) -> str:           # drop "  · TTL …" suffix + trailing dot
        return str(v).split("  ·")[0].strip().rstrip(".")

    # NS / MX hosts: resolved graph nodes carry IPs; DNS records may add more (no IPs).
    ns_hosts: dict[str, list] = {}
    mx_hosts: dict[str, list] = {}
    for h, n in gnodes.items():
        if n.get("kind") == "ns":
            ns_hosts[h] = sorted(n.get("ips") or [])
        elif n.get("kind") == "mx":
            mx_hosts[h] = sorted(n.get("ips") or [])
    for recs in dns.values():
        for v in (recs.get("NS") or []):
            h = _clean(v)
            if h:
                ns_hosts.setdefault(h, [])
        for v in (recs.get("MX") or []):
            toks = _clean(v).split()     # "10 mail.example.com" → take the host
            h = toks[-1] if toks else ""
            if h:
                mx_hosts.setdefault(h, [])

    apex = dgraph.get("apex") or (sorted(dns.keys(), key=len)[0] if dns else (
        ".".join(next(iter(subs), "domain").split(".")[-2:]) if subs else "domain"))
    apex_ips = sorted((gnodes.get(apex) or {}).get("ips") or [])

    nodes: list[dict] = [{"host": apex, "kind": "apex", "ips": apex_ips}]
    nodes += [{"host": h, "kind": "ns", "ips": ips} for h, ips in ns_hosts.items()]
    nodes += [{"host": h, "kind": "mx", "ips": ips} for h, ips in mx_hosts.items()]
    # EVERY subdomain from the aggregate, IPs merged with the resolved graph's.
    for host, e in subs.items():
        if host == apex or host in ns_hosts or host in mx_hosts:
            continue
        ips = set(e.get("ips") or [])
        gn = gnodes.get(host)
        if gn:
            ips |= set(gn.get("ips") or [])
        nodes.append({"host": host, "kind": "sub", "ips": sorted(ips)})
    # Any resolved-graph subs not already in the aggregate (belt-and-suspenders).
    for h, n in gnodes.items():
        if n.get("kind") == "sub" and h not in subs and h != apex:
            nodes.append({"host": h, "kind": "sub", "ips": sorted(n.get("ips") or [])})
    return {"apex": apex, "nodes": nodes, "ips": ip_info}


