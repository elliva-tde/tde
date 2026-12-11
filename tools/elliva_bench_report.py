#!/usr/bin/env python3
"""elliva_bench_report.py - HTML report for elliva-benchmark-advanced.sh.

    python3 elliva_bench_report.py RESULT_DIR [--logo logo.jpg]

Reads results.csv, scaling.csv and environment.txt from RESULT_DIR and writes
RESULT_DIR/report.html: summary of the cost of encryption, charts (inline SVG,
no internet access needed) and full tables.

Copyright (c) 2026, Elliva Software Consulting
"""
import base64, csv, html, mimetypes, os, sys

VARIANTS = ["plain", "cols", "heap"]
LABEL = {"plain": "Not encrypted", "cols": "Encrypted columns (enc_*)", "heap": "Encrypted table (elliva_heap)"}
COLOR = {"plain": "#257de0", "cols": "#f47230", "heap": "#00b894"}
TEXT, TEXT2, GRID = "#191919", "#666666", "#e6e6e6"


def num(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return None


def load(d):
    res = {}
    with open(os.path.join(d, "results.csv")) as f:
        for r in csv.DictReader(f):
            res[(r["variant"], r["test"], r["metric"])] = (num(r["value"]), r["unit"])
    scale = []
    p = os.path.join(d, "scaling.csv")
    if os.path.exists(p):
        with open(p) as f:
            scale = list(csv.DictReader(f))
    env = {}
    p = os.path.join(d, "environment.txt")
    if os.path.exists(p):
        for line in open(p):
            if "=" in line:
                k, v = line.rstrip("\n").split("=", 1)
                env[k] = v
    return res, scale, env


def fmt(v, unit=""):
    if v is None:
        return "–"
    if v == 0:
        return "0" + (" " + unit if unit else "")
    if abs(v) >= 1000:
        s = f"{v:,.0f}"
    elif abs(v) >= 100:
        s = f"{v:.0f}"
    elif abs(v) >= 10:
        s = f"{v:.1f}"
    else:
        s = f"{v:.2f}"
    return s + (" " + unit if unit else "")


def nice_max(v):
    if v <= 0:
        return 1
    import math
    e = 10 ** math.floor(math.log10(v))
    for m in (1, 2, 2.5, 5, 10):
        if v <= m * e:
            return m * e
    return 10 * e


def legend():
    items = "".join(
        f'<span class="lg"><span class="sw" style="background:{COLOR[v]}"></span>{html.escape(LABEL[v])}</span>'
        for v in VARIANTS)
    return f'<div class="legend">{items}</div>'


def bar_chart(title, groups, unit, note="", ref=None, labels=False):
    """groups: list of (group label, {variant: value}). Grouped vertical bars."""
    groups = [(g, vals) for g, vals in groups if any(vals.get(v) is not None for v in VARIANTS)]
    if not groups:
        return ""
    W, H, L, B, T = 720, 260, 56, 40, 14
    pw, ph = W - L - 10, H - B - T
    vmax = nice_max(max(vals.get(v) or 0 for _, vals in groups for v in VARIANTS))
    gw = pw / len(groups)
    bw = min(34, (gw - 18) / 3)
    s = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="{html.escape(title)}">']
    for i in range(5):
        y = T + ph - ph * i / 4
        s.append(f'<line x1="{L}" x2="{W-10}" y1="{y:.1f}" y2="{y:.1f}" stroke="{GRID}" stroke-width="1"/>')
        s.append(f'<text x="{L-6}" y="{y+4:.1f}" text-anchor="end" class="ax">{fmt(vmax*i/4)}</text>')
    for gi, (g, vals) in enumerate(groups):
        x0 = L + gi * gw + (gw - 3 * bw - 4) / 2
        for vi, v in enumerate(VARIANTS):
            val = vals.get(v)
            if val is None:
                continue
            h = max(1, ph * val / vmax)
            x = x0 + vi * (bw + 2)
            y = T + ph - h
            r = min(4, bw / 2, h)
            s.append(f'<path d="M{x:.1f},{T+ph:.1f} V{y+r:.1f} Q{x:.1f},{y:.1f} {x+r:.1f},{y:.1f} '
                     f'H{x+bw-r:.1f} Q{x+bw:.1f},{y:.1f} {x+bw:.1f},{y+r:.1f} V{T+ph:.1f} Z" fill="{COLOR[v]}">'
                     f'<title>{html.escape(g)} – {html.escape(LABEL[v])}: {fmt(val, unit)}</title></path>')
            if labels:
                s.append(f'<text x="{x+bw/2:.1f}" y="{y-5:.1f}" text-anchor="middle" class="ax">{fmt(val)}×</text>')
        s.append(f'<text x="{L + gi*gw + gw/2:.1f}" y="{H-B+18}" text-anchor="middle" class="xl">{html.escape(g)}</text>')
    s.append(f'<line x1="{L}" x2="{W-10}" y1="{T+ph}" y2="{T+ph}" stroke="{TEXT2}" stroke-width="1"/>')
    if ref is not None and ref <= vmax:
        y = T + ph - ph * ref / vmax
        s.append(f'<line x1="{L}" x2="{W-10}" y1="{y:.1f}" y2="{y:.1f}" stroke="{TEXT}" stroke-width="1" stroke-dasharray="4 3"/>')
    s.append("</svg>")
    return (f'<figure><figcaption>{html.escape(title)} <span class="u">({html.escape(unit)})</span></figcaption>'
            f'{legend()}{"".join(s)}{f"<p class=note>{html.escape(note)}</p>" if note else ""}</figure>')


def line_chart(title, series, unit, xlabel):
    """series: {variant: [(x, y), ...]} with x = client count (log2 spacing)."""
    xs = sorted({x for pts in series.values() for x, _ in pts})
    if len(xs) < 2:
        return ""
    W, H, L, B, T, R = 720, 280, 56, 44, 14, 150
    pw, ph = W - L - R, H - B - T
    vmax = nice_max(max(y for pts in series.values() for _, y in pts))
    pos = {x: L + pw * i / (len(xs) - 1) for i, x in enumerate(xs)}
    s = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="{html.escape(title)}">']
    for i in range(5):
        y = T + ph - ph * i / 4
        s.append(f'<line x1="{L}" x2="{L+pw}" y1="{y:.1f}" y2="{y:.1f}" stroke="{GRID}"/>')
        s.append(f'<text x="{L-6}" y="{y+4:.1f}" text-anchor="end" class="ax">{fmt(vmax*i/4)}</text>')
    for x in xs:
        s.append(f'<text x="{pos[x]:.1f}" y="{T+ph+18}" text-anchor="middle" class="xl">{x}</text>')
    s.append(f'<text x="{L+pw/2:.1f}" y="{H-6}" text-anchor="middle" class="ax">{html.escape(xlabel)}</text>')
    ends = []
    for v in VARIANTS:
        pts = sorted(series.get(v, []))
        if not pts:
            continue
        d = " ".join(f'{"M" if i == 0 else "L"}{pos[x]:.1f},{T+ph-ph*y/vmax:.1f}' for i, (x, y) in enumerate(pts))
        s.append(f'<path d="{d}" fill="none" stroke="{COLOR[v]}" stroke-width="2" stroke-linejoin="round"/>')
        for x, y in pts:
            s.append(f'<circle cx="{pos[x]:.1f}" cy="{T+ph-ph*y/vmax:.1f}" r="4" fill="{COLOR[v]}" stroke="#fff" stroke-width="2">'
                     f'<title>{html.escape(LABEL[v])}, {x} clients: {fmt(y, unit)}</title></circle>')
        ends.append([T + ph - ph * pts[-1][1] / vmax, v])
    # direct labels at line ends, pushed apart
    ends.sort()
    for i in range(1, len(ends)):
        if ends[i][0] - ends[i-1][0] < 14:
            ends[i][0] = ends[i-1][0] + 14
    for y, v in ends:
        s.append(f'<text x="{L+pw+8}" y="{y+4:.1f}" class="dl">{html.escape(LABEL[v].split(" (")[0])}</text>')
    s.append(f'<line x1="{L}" x2="{L+pw}" y1="{T+ph}" y2="{T+ph}" stroke="{TEXT2}"/>')
    s.append("</svg>")
    return (f'<figure><figcaption>{html.escape(title)} <span class="u">({html.escape(unit)})</span></figcaption>'
            f'{legend()}{"".join(s)}</figure>')


def main():
    d = sys.argv[1]
    logo = sys.argv[sys.argv.index("--logo") + 1] if "--logo" in sys.argv else None
    res, scale, env = load(d)
    g = lambda v, t, m: res.get((v, t, m), (None, ""))[0]

    def cost(t, m, v, lower_better=True):
        p, e = g("plain", t, m), g(v, t, m)
        if p is None or e is None or p == 0 or e == 0:
            return None
        return e / p if lower_better else p / e

    # ---- headline tiles
    maxc = max((int(r["clients"]) for r in scale), default=0)
    mixed = {(r["variant"], int(r["clients"])): r for r in scale if r["workload"] == "mixed"}
    tiles = []
    for v in ("cols", "heap"):
        a, b = mixed.get(("plain", maxc)), mixed.get((v, maxc))
        if a and b and num(a["tps"]) and num(b["tps"]):
            drop = 100 * (1 - num(b["tps"]) / num(a["tps"]))
            tiles.append((f"{drop:.0f}%", f"lower OLTP throughput, {LABEL[v]}, {maxc} clients"))
        c = cost("scan_warm", "seconds", v)
        if c:
            tiles.append((f"{c:.1f}×", f"full-scan time, {LABEL[v]}"))
    c = cost("size", "total_mb", "heap")
    if c:
        tiles.append((f"{100*(c-1):+.0f}%", "disk space, elliva_heap vs plain"))
    ce = g("heap", "crypt_encrypt", "mb_per_s")
    if ce:
        tiles.append((f"{ce:,.0f} MB/s", "backup encryption speed (elliva_crypt)"))

    parts = []
    # ---- charts
    rel = lambda t: {v: (g(v, t, "seconds") / g("plain", t, "seconds")) if g(v, t, "seconds") and g("plain", t, "seconds") else None
                     for v in ("cols", "heap")}
    parts.append(bar_chart("Time of each operation relative to the unencrypted table", [
        ("Bulk load", rel("load")), ("Create index", rel("index")), ("Full scan (memory)", rel("scan_warm")),
        ("Full scan (disk)", rel("scan_cold")), ("VACUUM", rel("vacuum"))],
        "times the unencrypted time, lower is better", ref=1.0, labels=True,
        note="Dashed line: the unencrypted table (1.0). Seconds for each operation are in the table below."))
    if scale:
        def ser(w, col):
            out = {}
            for r in scale:
                if r["workload"] == w and num(r[col]) is not None:
                    out.setdefault(r["variant"], []).append((int(r["clients"]), num(r[col])))
            return out
        parts.append(line_chart("Mixed OLTP throughput by number of clients", ser("mixed", "tps"),
                                "transactions/s, higher is better", "concurrent clients"))
        parts.append(line_chart("Mixed OLTP 95th-percentile latency by number of clients", ser("mixed", "p95_ms"),
                                "ms, lower is better", "concurrent clients"))
        at = lambda w, col: {r["variant"]: num(r[col]) for r in scale if r["workload"] == w and int(r["clients"]) == maxc}
        cpu = lambda w: {v: (at(w, "cpu_user_ms_tx").get(v) or 0) + (at(w, "cpu_sys_ms_tx").get(v) or 0) or None for v in VARIANTS}
        parts.append(bar_chart(f"Database CPU per transaction at {maxc} clients", [
            ("Look up 1 row", cpu("lookup")), ("Range 1000 rows", cpu("range")),
            ("Update 1 row", cpu("update")), ("Mixed OLTP", cpu("mixed"))],
            "CPU ms per transaction (user + system), lower is better"))
        parts.append(bar_chart(f"WAL written per transaction at {maxc} clients", [
            ("Update 1 row", at("update", "wal_bytes_tx")), ("Mixed OLTP", at("mixed", "wal_bytes_tx"))],
            "bytes, lower is better"))
    parts.append(bar_chart("Disk space", [
        ("Table", {v: g(v, "size", "table_mb") for v in VARIANTS}),
        ("Indexes", {v: g(v, "size", "index_mb") for v in VARIANTS}),
        ("Total", {v: g(v, "size", "total_mb") for v in VARIANTS})], "MB"))

    # ---- tables
    def row(label, t, m, unit, lower=True):
        vals = [g(v, t, m) for v in VARIANTS]
        if all(x is None for x in vals):
            return ""
        c1, c2 = cost(t, m, "cols", lower), cost(t, m, "heap", lower)
        tds = "".join(f"<td>{fmt(x)}</td>" for x in vals)
        f = lambda c: f"{c:.2f}×" if c else "–"
        return f"<tr><td>{html.escape(label)}</td>{tds}<td>{f(c1)}</td><td>{f(c2)}</td><td>{unit}</td></tr>"

    rows = [
        row("Bulk load: time", "load", "seconds", "s"),
        row("Bulk load: rows per second", "load", "rows_per_s", "rows/s", False),
        row("Bulk load: CPU user", "load", "cpu_user_s", "s"),
        row("Bulk load: CPU system", "load", "cpu_sys_s", "s"),
        row("Bulk load: WAL per row", "load", "wal_bytes_per_row", "bytes"),
        row("Create index: time", "index", "seconds", "s"),
        row("Create index: CPU user", "index", "cpu_user_s", "s"),
        row("Table size", "size", "table_mb", "MB"),
        row("Index size", "size", "index_mb", "MB"),
        row("Total size", "size", "total_mb", "MB"),
        row("Full scan in memory: time", "scan_warm", "seconds", "s"),
        row("Full scan in memory: throughput", "scan_warm", "mb_per_s", "MB/s", False),
        row("Full scan in memory: CPU user", "scan_warm", "cpu_user_s", "s"),
        row("Full scan from disk: time", "scan_cold", "seconds", "s"),
        row("Full scan from disk: throughput", "scan_cold", "mb_per_s", "MB/s", False),
        row("VACUUM (FREEZE): time", "vacuum", "seconds", "s"),
        row("VACUUM: WAL", "vacuum", "wal_mb", "MB"),
    ]
    main_table = ("<table><tr><th>Test</th>" + "".join(f"<th>{html.escape(LABEL[v])}</th>" for v in VARIANTS)
                  + "<th>enc_* cost</th><th>elliva_heap cost</th><th>Unit</th></tr>" + "".join(rows) + "</table>")

    srows = "".join(
        "<tr>" + "".join(f"<td>{html.escape(x)}</td>" for x in (
            r["workload"], LABEL[r["variant"]], r["clients"], fmt(num(r["tps"])), fmt(num(r["lat_avg_ms"])),
            fmt(num(r["p50_ms"])), fmt(num(r["p95_ms"])), fmt(num(r["p99_ms"])),
            fmt(num(r["cpu_user_ms_tx"])), fmt(num(r["cpu_sys_ms_tx"])), fmt(num(r["wal_bytes_tx"])),
            fmt(num(r["hit_ratio"])), fmt(num(r["host_cpu_pct"])))) + "</tr>"
        for r in sorted(scale, key=lambda r: (r["workload"] != "mixed", r["workload"], int(r["clients"]), VARIANTS.index(r["variant"]))))
    scale_table = ("<table><tr><th>Workload</th><th>Variant</th><th>Clients</th><th>tx/s</th><th>Avg ms</th>"
                   "<th>p50 ms</th><th>p95 ms</th><th>p99 ms</th><th>CPU user ms/tx</th><th>CPU sys ms/tx</th>"
                   "<th>WAL B/tx</th><th>Cache hit %</th><th>Host CPU %</th></tr>" + srows + "</table>") if scale else ""

    kv, kc = g("heap", "key_verify", "latency_ms"), g("heap", "key_cold", "latency_ms")
    extra = []
    if kv is not None:
        extra.append(f"<tr><td>Principal key round trip to the key provider (verify)</td><td>{fmt(kv, 'ms')}</td></tr>")
        extra.append(f"<tr><td>Same, with the key cache emptied first</td><td>{fmt(kc, 'ms')}</td></tr>")
    for label, v, t, m, u in [
        ("pg_dump -Fc (no backup encryption): time", "plain", "backup_logical", "seconds", "s"),
        ("pg_dump -Fc: size", "plain", "backup_logical", "size_mb", "MB"),
        ("elliva-backup.sh logical (encrypted): time", "heap", "backup_logical", "seconds", "s"),
        ("elliva-backup.sh logical: size", "heap", "backup_logical", "size_mb", "MB"),
        ("elliva-backup.sh verify: time", "heap", "backup_verify", "seconds", "s"),
        ("pg_restore (no backup encryption): time", "plain", "restore_logical", "seconds", "s"),
        ("elliva-backup.sh restore-logical: time", "heap", "restore_logical", "seconds", "s"),
        ("elliva_crypt encryption speed", "heap", "crypt_encrypt", "mb_per_s", "MB/s"),
        ("elliva_crypt decryption + verification speed", "heap", "crypt_decrypt", "mb_per_s", "MB/s"),
    ]:
        x = g(v, t, m)
        if x is not None:
            extra.append(f"<tr><td>{html.escape(label)}</td><td>{fmt(x, u)}</td></tr>")
    extra_table = "<table><tr><th>Measurement</th><th>Result</th></tr>" + "".join(extra) + "</table>" if extra else ""

    logotag = ""
    if logo and os.path.exists(logo):
        mt = mimetypes.guess_type(logo)[0] or "image/jpeg"
        logotag = f'<img src="data:{mt};base64,{base64.b64encode(open(logo, "rb").read()).decode()}" alt="Elliva" style="height:56px">'
    tiles_html = "".join(f'<div class="tile"><div class="big">{html.escape(a)}</div><div class="cap">{html.escape(b)}</div></div>'
                         for a, b in tiles)
    meta = " · ".join(x for x in [
        env.get("version", ""), env.get("elliva_tde", ""),
        f'CPU {env.get("cpu", "?")} ({env.get("cores", "?")} cores, AES-NI {env.get("aesni", "?")})',
        f'RAM {env.get("ram_gb", "?")} GB', f'shared_buffers {env.get("shared_buffers", "?")}',
        f'{env.get("rows", "?")} rows', f'{env.get("duration", "?")} s per run', env.get("date", "")] if x)
    title = env.get("title", "")
    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>elliva_tde advanced performance analysis</title>
<style>
 body{{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:{TEXT};margin:32px auto;max-width:1100px;padding:0 20px}}
 h1{{font-size:22px;margin:16px 0 4px}} h2{{font-size:17px;margin:30px 0 8px}} .meta{{color:{TEXT2};font-size:13px}}
 .tiles{{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0}} .tile{{border:1px solid {GRID};border-radius:8px;padding:12px 16px;min-width:180px;flex:1}}
 .big{{font-size:26px;font-weight:600}} .cap{{color:{TEXT2};font-size:12.5px}}
 figure{{margin:18px 0 26px}} figcaption{{font-weight:600;margin-bottom:4px}} .u{{font-weight:400;color:{TEXT2}}}
 svg{{width:100%;height:auto;display:block}} .ax{{font-size:11px;fill:{TEXT2}}} .xl{{font-size:12px;fill:{TEXT}}} .dl{{font-size:12px;fill:{TEXT}}}
 .legend{{display:flex;gap:16px;font-size:12.5px;color:{TEXT};margin:4px 0}} .lg{{display:flex;align-items:center;gap:6px}}
 .sw{{width:12px;height:12px;border-radius:3px;display:inline-block}}
 table{{border-collapse:collapse;width:100%;margin-bottom:22px;font-size:13px}} th,td{{text-align:left;padding:5px 8px;border-bottom:1px solid {GRID}}}
 th{{background:#f4f6f9}} td{{font-variant-numeric:tabular-nums}} .note{{color:{TEXT2};font-size:12.5px}}
 footer{{color:{TEXT2};font-size:12px;margin-top:24px}}
</style></head><body>
{logotag}
<h1>elliva_tde advanced performance analysis{(" – " + html.escape(title)) if title else ""}</h1>
<div class="meta">{html.escape(meta)}</div>
<div class="tiles">{tiles_html}</div>
<h2>Charts</h2>
{"".join(parts)}
<h2>Single-session operations</h2>
{main_table}
<p class="note">Cost: how many times the unencrypted figure (for throughput: how many times slower). CPU is the database
sessions' own CPU time, split into user (computation, including encryption) and system (kernel: I/O, memory).</p>
<h2>Concurrency, latency percentiles and resources</h2>
{scale_table}
<p class="note">Latency percentiles come from every transaction (pgbench per-transaction log). WAL B/tx is the WAL written
divided by transactions. Cache hit % is the shared-buffer hit ratio of the benchmark database during the run.</p>
<h2>Keys and backups</h2>
{extra_table}
<footer>Produced with tools/elliva-benchmark-advanced.sh (elliva_tde, Elliva Software Consulting).
Raw data: results.csv, scaling.csv; full output: benchmark.log.</footer>
</body></html>"""
    open(os.path.join(d, "report.html"), "w").write(doc)
    print("report:", os.path.join(d, "report.html"))


if __name__ == "__main__":
    main()
