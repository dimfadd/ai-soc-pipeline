"""Diagram arsitektur lima lapisan, hitam putih, untuk paper (lebar dua kolom).

Setiap teks diukur terhadap kotaknya. Skrip gagal bila jaraknya ke garis kurang dari MIN_PT.
"""
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, Rectangle

MIN_PT = 4.0
plt.rcParams.update({"font.family": "Times New Roman", "font.size": 8.5})
fig = plt.figure(figsize=(7.1, 2.75))
ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, 710); ax.set_ylim(0, 275); ax.axis("off")
cek = []

def kotak(x, y, w, h, baris, ls="-"):
    r = ax.add_patch(Rectangle((x, y), w, h, fill=False, lw=0.9, ls=ls, ec="black"))
    n = len(baris); langkah = 14
    atas = y + h / 2 + (n - 1) * langkah / 2
    for i, (teks, tebal) in enumerate(baris):
        t = ax.text(x + w / 2, atas - i * langkah, teks, ha="center", va="center",
                    weight="bold" if tebal else "normal")
        cek.append((r, t))

def panah(a, b, gaya="-|>"):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle=gaya, mutation_scale=9, lw=0.9,
                                 color="black", shrinkA=0, shrinkB=0))

W, H, Y, X0, G = 118, 96, 100, 10, 25
isi = [
    ["Lapisan 1", "Pengumpulan", "Suricata", "(flow jaringan)"],
    ["Lapisan 2", "Pra-pemrosesan", "Python dan", "Redis Stream"],
    ["Lapisan 3", "Inferensi AI", "FastAPI, XGBoost,", "TreeSHAP"],
    ["Lapisan 4", "Korelasi dan SIEM", "MITRE ATT&CK,", "Elasticsearch"],
    ["Lapisan 5", "Respons (SOAR)", "Catat, eskalasi,", "blokir, rollback"],
]
xs = [X0 + i * (W + G) for i in range(5)]
for x, b in zip(xs, isi):
    kotak(x, Y, W, H, [(b[0], True), (b[1], True), (b[2], False), (b[3], False)])
for i in range(4):
    panah((xs[i] + W, Y + H / 2), (xs[i + 1], Y + H / 2))
kotak(xs[0], 16, W, 50, [("Lab terisolasi", False), ("target dan penyerang", False)], ls="--")
panah((xs[0] + W / 2, 66), (xs[0] + W / 2, Y))
kotak(xs[4], 16, W, 50, [("Analis menyetujui", False), ("atau membatalkan", False)])
panah((xs[4] + W / 2, 66), (xs[4] + W / 2, Y), "<|-|>")
# aturan iptables dari lapisan 5 kembali ke target di lab
yj, xk, xl = 236, xs[4] + W / 2, 3
ax.plot([xk, xk, xl, xl], [Y + H, yj, yj, 41], color="black", lw=0.9)
panah((xl, 41), (xs[0], 41))
ax.text(355, yj + 11, "Aturan iptables pada target", ha="center", va="center")

fig.canvas.draw()
rd = fig.canvas.get_renderer(); pt = 72 / fig.dpi; terkecil = 1e9
for r, t in cek:
    a, b = r.get_window_extent(rd), t.get_window_extent(rd)
    d = min(b.x0 - a.x0, a.x1 - b.x1, b.y0 - a.y0, a.y1 - b.y1) * pt
    terkecil = min(terkecil, d)
    assert d >= MIN_PT, f"teks '{t.get_text()}' terlalu dekat garis: {d:.1f} pt"
out = Path(__file__).resolve().parents[1] / "results" / "fig_arsitektur.png"
fig.savefig(out, dpi=300)
print(f"tersimpan: {out.name}, jarak teks terkecil {terkecil:.1f} pt")
