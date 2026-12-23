"""Deck graphs (PNG, light background, 16:9-friendly) from the CSVs in results/.

  restore_modes.png    median time to first response and to first full touch per restore mode
                       (and restore_modes_cold / _nospin from restore_<tag>_cold.csv / _nospin.csv)
All restore timings are END TO END (from "restore requested", so DEK unwrap and handler startup count);
whiskers are the interquartile range over the repetitions.
  clone_dups.png       A3: share of 1,000 clones that share each RNG's output, per gate level
  secret_scan.png      A1: planted secrets recovered from the snapshot file
  fault_layers.png     A2: which defence layer catches each fault class (% of trials)
  kv_latency.png       Key Vault unwrap latency, laptop vs in-region VM (if both CSVs exist)
  sweep_<tag>.png      total restore time vs working-set size and vs guest memory size (two panels, shared y)
  workloads_<tag>.png  real functions x input size, incl. prefetch with the other input's working set (drift)
  coldstart_<tag>.png  end-to-end cold start split into its parts, baseline vs secure vs secure + DEK cache

Usage (from harness/ via py.sh): python3 ../plots/make_plots.py [--tag azure|laptop] [--restore CSV]
Writes into plots/out/. Palette: the dataviz reference categorical slots, validated (light mode);
values are always printed on the bars, so identity and value never depend on color alone.
"""
import argparse
import csv
import statistics
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
OUT = ROOT / "plots" / "out"
BLUE, ORANGE, AQUA, YELLOW = "#2a78d6", "#eb6834", "#1baf7a", "#eda100"
INK, INK2, GRID, SURFACE = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"
MODES = ["file", "plain-eager", "plain-lazy", "plain-prefetch", "enc-eager", "enc-lazy", "enc-prefetch"]
PINK, GREEN, VIOLET = "#e87ba4", "#008300", "#7a5cd6"
MODE_COLORS = dict(zip(MODES, [BLUE, ORANGE, AQUA, VIOLET, YELLOW, PINK, GREEN]))


def fl(r, k):
    v = r.get(k)
    return float(v) if v not in (None, "") else 0.0


def e2e_first(r):
    return fl(r, "control_ms") + fl(r, "first_resp_ms")


def med_iqr(vals):
    vals = sorted(vals)
    m = statistics.median(vals)
    if len(vals) < 4:
        return m, (0.0, 0.0)
    q = statistics.quantiles(vals, n=4)
    return m, (max(m - q[0], 0.0), max(q[2] - m, 0.0))

plt.rcParams.update({
    "font.size": 12, "axes.edgecolor": GRID, "axes.labelcolor": INK2, "xtick.color": INK2,
    "ytick.color": INK2, "text.color": INK, "axes.spines.top": False, "axes.spines.right": False,
    "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
    "legend.frameon": False,
})


def rows(path):
    with open(path, newline="") as fh:
        return list(csv.DictReader(fh))


def label_bars(ax, bars, fmt, horizontal=False):
    for b in bars:
        v = b.get_width() if horizontal else b.get_height()
        if horizontal:
            ax.annotate(fmt(v), (v, b.get_y() + b.get_height() / 2), xytext=(4, 0), textcoords="offset points",
                        va="center", fontsize=10, color=INK2)
        else:
            ax.annotate(fmt(v), (b.get_x() + b.get_width() / 2, v), xytext=(0, 3), textcoords="offset points",
                        ha="center", fontsize=10, color=INK2)


def finish(fig, ax, name, title, xgrid=False):
    ax.set_title(title, loc="left", fontsize=14, color=INK, pad=12)
    ax.grid(axis="x" if xgrid else "y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    fig.tight_layout()
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / name, dpi=200)
    plt.close(fig)
    print("wrote", OUT / name)


def restore_modes(path, tag, suffix="", what=""):
    data = rows(path)
    modes = [m for m in MODES if any(r["mode"] == m for r in data)]
    stat = lambda m, f: med_iqr([f(r) for r in data if r["mode"] == m])
    first = [stat(m, e2e_first) for m in modes]
    total = [stat(m, lambda r: fl(r, "e2e_ms")) for m in modes]
    fig, ax = plt.subplots(figsize=(10, 5.6))
    y = range(len(modes))
    h = 0.38
    err = lambda s: dict(xerr=[[e[0] for _, e in s], [e[1] for _, e in s]], error_kw=dict(ecolor=INK2, capsize=2, lw=1))
    b1 = ax.barh([i - h / 2 - 0.01 for i in y], [m for m, _ in first], h, color=BLUE, label="first response", **err(first))
    b2 = ax.barh([i + h / 2 + 0.01 for i in y], [m for m, _ in total], h, color=ORANGE,
                 label="first full touch of working set", **err(total))
    label_bars(ax, b1, lambda v: f"  {v:.0f}", horizontal=True)
    label_bars(ax, b2, lambda v: f"  {v:.0f}", horizontal=True)
    ax.set_yticks(list(y), modes)
    ax.invert_yaxis()
    ax.set_xlabel("ms after the restore is requested, end to end (median, IQR whiskers)")
    ax.legend(loc="lower right")
    finish(fig, ax, f"restore_modes{suffix}_{tag}.png", f"Restore time by mode{what} ({tag}, {Path(path).name})", xgrid=True)


def clone_dups(path, tag):
    data = rows(path)
    sources = [("urandom", "os.urandom (kernel)"), ("py_random", "Python random"), ("openssl", "OpenSSL RAND"),
               ("instance_id", "instance id")]
    colors = [BLUE, ORANGE, AQUA, YELLOW]
    gates = [r["gate"] for r in data]
    names = {"none": "no gate", "kernel": "kernel-only reseed", "full": "full gate"}
    fig, ax = plt.subplots(figsize=(10, 5.2))
    w = 0.2
    for k, ((key, label), c) in enumerate(zip(sources, colors)):
        vals = [100 * float(r[f"{key}_dup_rate"]) for r in data]
        bars = ax.bar([g + (k - 1.5) * (w + 0.02) for g in range(len(gates))], vals, w, color=c, label=label)
        label_bars(ax, bars, lambda v: f"{v:.0f}%")
    ax.set_xticks(range(len(gates)), [names.get(g, g) for g in gates])
    ax.set_ylim(0, 115)
    ax.set_ylabel(f"clones sharing their value (%), n = {data[0]['clones']}")
    ax.legend(ncols=4, loc="upper center", bbox_to_anchor=(0.5, 1.02))
    finish(fig, ax, f"clone_dups_{tag}.png", "Duplicated RNG output across clones of one snapshot")


def secret_scan(path, tag):
    data = rows(path)
    names = {"sec_baked": "secrets live", "sec_wiped": "buffers zeroed first"}
    labels = [f"{names.get(r['snapshot'], r['snapshot'])}\n{r['file']} file" for r in data]
    vals = [float(r["known_pct"]) for r in data]
    fig, ax = plt.subplots(figsize=(10, 4.6))
    bars = ax.bar(range(len(vals)), vals, 0.5, color=[ORANGE if r["file"] == "plain" else BLUE for r in data])
    label_bars(ax, bars, lambda v: f"{v:.0f} / 100")
    ax.set_xticks(range(len(vals)), labels)
    ax.set_ylim(0, 115)
    ax.set_ylabel("planted secrets recovered (%)")
    finish(fig, ax, f"secret_scan_{tag}.png", "Secrets an attacker reads from the stored snapshot")


def fault_layers(path, tag):
    data = [r for r in rows(path) if r["class"] not in ("control", "clean_pages")]
    layers = [("caught_sig", "manifest signature"), ("caught_merkle", "Merkle root of tags"),
              ("caught_page", "per-page GCM tag"), ("detected", "detected overall")]
    fig, ax = plt.subplots(figsize=(10, 5.2))
    for j, r in enumerate(data):
        for i, (k, _) in enumerate(layers):
            pct = 100 * int(r[k]) / int(r["trials"])
            ax.add_patch(plt.Rectangle((i + 0.04, j + 0.06), 0.92, 0.88,
                                       color=(BLUE if i < 3 else AQUA) if pct else "#f0efec"))
            ax.text(i + 0.5, j + 0.5, f"{pct:.0f}%", ha="center", va="center", fontsize=10,
                    color="white" if pct else INK2)
    ax.set_xlim(0, len(layers))
    ax.set_ylim(len(data), 0)
    ax.set_xticks([i + 0.5 for i in range(len(layers))], [l for _, l in layers])
    ax.set_yticks([j + 0.5 for j in range(len(data))], [r["class"] for r in data])
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ctrl = next(r for r in rows(path) if r["class"] == "control")
    clean = next(r for r in rows(path) if r["class"] == "clean_pages")
    n = sum(int(r["trials"]) for r in data)
    ax.set_xlabel(f"{n} faults; false positives: {ctrl['detected']}/{ctrl['trials']} controls, "
                  f"{clean['detected']}/{clean['trials']} clean pages")
    ax.set_title("Which layer catches each fault (% of trials)", loc="left", fontsize=14, pad=12)
    fig.tight_layout()
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / f"fault_layers_{tag}.png", dpi=200)
    plt.close(fig)
    print("wrote", OUT / f"fault_layers_{tag}.png")


def sweep(path, tag):
    data = rows(path)
    colors = MODE_COLORS
    markers = dict(zip(MODES, ["o", "s", "^", "X", "D", "v", "P"]))
    modes = [m for m in MODES if any(r["mode"] == m for r in data)]
    key = "e2e_ms" if data[0].get("e2e_ms") else "total_ms"
    med = lambda rs: statistics.median(float(r[key]) for r in rs)
    panels = [("ws_mb", "256", "mem_mib", "working-set size (MB), 256 MB guest"),
              ("mem_mib", "64", "ws_mb", "guest memory (MiB), 64 MB working set")]
    fig, axes = plt.subplots(1, 2, figsize=(12, 5.4), sharey=True)
    for ax, (x, fixed_val, fixed, xlabel) in zip(axes, panels):
        for m in modes:
            pts = sorted({int(r[x]) for r in data if r[fixed] == fixed_val})
            ys = [med([r for r in data if r["mode"] == m and r[fixed] == fixed_val and int(r[x]) == v]) for v in pts]
            ax.plot(pts, ys, color=colors[m], marker=markers[m], markersize=8, linewidth=2,
                    markeredgecolor=SURFACE, markeredgewidth=2)
        ax.set_xticks(pts, [str(v) for v in pts])  # linear x: lazy modes are linear in WS pages
        ax.set_xlabel(xlabel)
        ax.grid(axis="y", color=GRID, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.margins(x=0.06)
    axes[0].set_ylabel("restore requested -> working set touched, ms (median)")
    axes[0].legend([plt.Line2D([], [], color=colors[m], marker=markers[m], linewidth=2) for m in modes], modes,
                   loc="upper left", fontsize=10)
    fig.suptitle(f"Restore time vs working-set and memory size ({tag})", x=0.01, ha="left", fontsize=14)
    fig.tight_layout()
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / f"sweep_{tag}.png", dpi=200)
    plt.close(fig)
    print("wrote", OUT / f"sweep_{tag}.png")


def workloads(path, tag):
    data = rows(path)
    fns = [f for f in ("json", "image", "ml") if any(r["fn"] == f for r in data)]
    names = {"json": "JSON API handler", "image": "image thumbnailer", "ml": "random-forest inference"}
    series = [("file", "file (unencrypted)", BLUE), ("pmatch", "plain-prefetch, same input's WS", VIOLET),
              ("enc-eager", "enc-eager", ORANGE), ("enc-lazy", "enc-lazy", AQUA),
              ("match", "enc-prefetch, same input's WS", YELLOW), ("other", "enc-prefetch, other input's WS", PINK)]
    if not any(r["variant"].startswith("plain-prefetch") for r in data):
        series.pop(1)
    tkey = "e2e_ms" if data[0].get("e2e_ms") else "total_ms"
    fig, axes = plt.subplots(2, len(fns), figsize=(4.4 * len(fns), 7.6), squeeze=False)
    for j, fn in enumerate(fns):
        for i, inp in enumerate(("small", "large")):
            ax = axes[i][j]
            rs = [r for r in data if r["fn"] == fn and r["input"] == inp]
            def pick(key):
                v = {"match": f"enc-prefetch:{inp}", "pmatch": f"plain-prefetch:{inp}",
                     "other": f"enc-prefetch:{'large' if inp == 'small' else 'small'}"}.get(key, key)
                return statistics.median(float(r[tkey]) for r in rs if r["variant"] == v)
            vals = [pick(k) for k, _, _ in series]
            bars = ax.bar(range(len(series)), vals, 0.8, color=[c for _, _, c in series], edgecolor=SURFACE, linewidth=2)
            label_bars(ax, bars, lambda v: f"{v:.0f}")
            warm = statistics.median(float(r["warm_ms"]) for r in rs)
            ax.axhline(warm, color=INK2, linewidth=1, linestyle="--")
            ax.annotate(f"warm {warm:.0f}", (len(series) - 0.5, warm), xytext=(0, 3), textcoords="offset points",
                        ha="right", fontsize=9, color=INK2)
            ax.set_xticks([])
            ax.set_ylim(0, max(vals) * 1.15)
            ax.set_title(f"{names[fn]}, {inp} input", loc="left", fontsize=11)
            ax.grid(axis="y", color=GRID, linewidth=0.8)
            ax.set_axisbelow(True)
        axes[1][j].set_xlabel(" ")
    axes[0][0].set_ylabel("ms, restore requested -> response (median)")
    axes[1][0].set_ylabel("ms, restore requested -> response (median)")
    fig.legend([plt.Rectangle((0, 0), 1, 1, color=c) for _, _, c in series], [l for _, l, _ in series],
               loc="lower center", ncols=3, fontsize=10)
    fig.suptitle(f"Real functions: cold restore time by mode ({tag}; y-scales differ per panel)", x=0.01, ha="left",
                 fontsize=14)
    fig.tight_layout(rect=(0, 0.07, 1, 1))
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / f"workloads_{tag}.png", dpi=200)
    plt.close(fig)
    print("wrote", OUT / f"workloads_{tag}.png")


def coldstart(path, tag):
    data = rows(path)
    parts = [("unwrap", "DEK unwrap", BLUE), ("start", "process start", ORANGE), ("load", "snapshot load", AQUA),
             ("resume", "resume -> ping", YELLOW), ("gate", "reseed gate", "#e87ba4"), ("request", "first request", "#008300")]
    configs = [c for c in ("baseline", "plain+prefetch", "secure", "secure+cache") if any(r["config"] == c for r in data)]
    names = {"baseline": "Firecracker, unencrypted", "plain+prefetch": "unencrypted + prefetch (control)",
             "secure": "ours (Key Vault each time)", "secure+cache": "ours + DEK cache"}
    fig, ax = plt.subplots(figsize=(11, 4.8))
    for y, cfg in enumerate(configs):
        rs = [r for r in data if r["config"] == cfg]
        left = 0.0
        for k, _, col in parts:
            w = statistics.median(float(r[f"{k}_ms"]) for r in rs)
            ax.barh(y, w, 0.6, left=left, color=col, edgecolor=SURFACE, linewidth=2)
            if w >= 18:
                ax.text(left + w / 2, y, f"{w:.0f}", ha="center", va="center", fontsize=9,
                        color=INK if col in (AQUA, YELLOW, "#e87ba4") else "white")
            left += w
        e2e = statistics.median(float(r["e2e_ms"]) for r in rs)
        ax.annotate(f"{e2e:.0f} ms end to end", (left, y), xytext=(6, 0), textcoords="offset points", va="center",
                    fontsize=10, color=INK)
    ax.set_yticks(range(len(configs)), [names[c] for c in configs])
    ax.invert_yaxis()
    ax.set_xlabel("ms from restore request to first response (medians of each part)")
    ax.margins(x=0.18)
    ax.legend([plt.Rectangle((0, 0), 1, 1, color=c) for _, _, c in parts], [l for _, l, _ in parts],
              loc="upper center", bbox_to_anchor=(0.45, -0.22), ncols=3, fontsize=10)
    finish(fig, ax, f"coldstart_{tag}.png", f"Where a cold start's time goes (image function, {tag})", xgrid=True)


def kv_latency():
    files = [("laptop (India → eastasia)", RES / "kv_latency_azure.csv"), ("VM in eastasia", RES / "kv_latency_azure_vm.csv")]
    files = [(n, p) for n, p in files if p.exists()]
    if len(files) < 2:
        return
    fig, ax = plt.subplots(figsize=(8, 4))
    stats = []
    for n, p in files:
        warm = sorted(float(r["unwrap_ms"]) for r in rows(p)[1:])
        stats.append((n, statistics.median(warm), warm[int(len(warm) * 0.95) - 1]))
    w = 0.36
    b1 = ax.bar([i - w / 2 - 0.01 for i in range(len(stats))], [s[1] for s in stats], w, color=BLUE, label="median")
    b2 = ax.bar([i + w / 2 + 0.01 for i in range(len(stats))], [s[2] for s in stats], w, color=ORANGE, label="p95")
    label_bars(ax, b1, lambda v: f"{v:.1f}")
    label_bars(ax, b2, lambda v: f"{v:.1f}")
    ax.set_xticks(range(len(stats)), [s[0] for s in stats])
    ax.set_ylabel("DEK unwrap, ms (warm client)")
    ax.legend()
    finish(fig, ax, "kv_latency.png", "Azure Key Vault unwrap latency")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="laptop")
    ap.add_argument("--restore", help="restore CSV (default restore_<tag>_t1.csv, else restore_laptop_kv_all.csv)")
    args = ap.parse_args()
    restore = Path(args.restore) if args.restore else RES / f"restore_{args.tag}_t1.csv"
    if not restore.exists():
        restore = RES / "restore_laptop_kv_all.csv"
    restore_modes(restore, args.tag)
    for suffix, what in (("_cold", ", cold page cache"), ("_nospin", ", handler sleeping in poll()"),
                         ("_gate", ", full reseed gate")):
        p = RES / f"restore_{args.tag}{suffix}.csv"
        if p.exists():
            restore_modes(p, args.tag, suffix, what)
    for fn, name in ((clone_dups, "clone_dups"), (secret_scan, "secret_scan"), (fault_layers, "fault_injection"),
                     (sweep, "sweep"), (workloads, "workloads"), (coldstart, "coldstart")):
        p = RES / f"{name}_{args.tag}.csv"
        if p.exists():
            fn(p, args.tag)
    kv_latency()


if __name__ == "__main__":
    main()
