"""Gambar paper dari data run2: antrean saat flood, FPR benign, dan potongan Kibana."""
import json
from datetime import datetime
from pathlib import Path
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from PIL import Image
O = Path(__file__).resolve().parents[1] / "results" / "run2"
plt.rcParams.update({"font.family": "Times New Roman", "font.size": 8, "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": .7})
T = lambda s: datetime.fromisoformat(s).timestamp()

fig, ax = plt.subplots(figsize=(3.4, 2.1))
for f, ls, c, lab, pos in (("off", "-", "0.55", "Satu per satu", (36, 64)), ("on", "-", "black", "Berkelompok", (47, 22))):
    r = [json.loads(l) for l in open(O / f"live_latency_{f}.jsonl") if l.strip()]
    b = min(T(x["flow_start"]) for x in r); d = {}
    for x in r: d.setdefault(int(T(x["t_eve"]) - b), []).append(x["pipeline_ms"] / 1e3)
    k = sorted(d); ax.plot(k, [sorted(d[i])[len(d[i]) // 2] for i in k], ls=ls, color=c, lw=1.4); ax.text(*pos, lab, color="black", ha="left")
ax.set_xlabel("Waktu flow diterbitkan Suricata sejak beban dimulai (detik)"); ax.set_ylabel("Median latensi pipa (detik)")
ax.set_ylim(0); ax.set_xlim(0); fig.tight_layout(pad=.3); fig.savefig(O / "fig_latensi.png", dpi=300)

m = json.load(open(O / "metrics.json"))["fpr_benign"]; p = m["sesudah_serangan_IP_sama_per_pendahulu"]
it = [("Seluruh benign uji", m["semua_benign_uji"]), ("Sesudah port scan", p["port_scan"]), ("Sesudah banjir HTTP", p["http_flood"]), ("Sesudah brute force", p["brute_force"])]
fig, ax = plt.subplots(figsize=(3.4, 1.65))
for y, (n, d) in enumerate(it[::-1]):
    lo, hi = d["wilson95"]; v = d["fpr"]
    ax.plot([lo * 100, hi * 100], [y, y], color="black", lw=1); ax.plot(v * 100, y, "o", color="black", ms=4)
    ax.text(17, y, f"{d['fp']}/{d['n']}".replace(",", "."), va="center", ha="left")
ax.axvline(5, color="0.5", lw=.8, ls="--"); ax.set_yticks(range(4), [n for n, _ in it[::-1]]); ax.set_xlim(0, 22.5); ax.set_ylim(-.5, 3.5)
ax.set_xticks([0, 5, 10, 15]); ax.set_xlabel("False positive rate (%)"); fig.tight_layout(pad=.3); fig.savefig(O / "fig_fpr.png", dpi=300)
Image.open(O / "siem_discover.png").convert("RGB").crop((488, 515, 2203, 1012)).save(O / "fig_siem.png")
