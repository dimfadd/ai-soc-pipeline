"""Proyeksi luring beban antrean analis akibat alarm palsu benign pada data uji.

Meniru soar/app.py: alert di bawah syarat blokir dinaikkan ke analis, paling banyak satu
per IP selama 60 detik, sisanya hanya dicatat. Waktu memakai t_eve.
"""
import json, sys
from collections import defaultdict
from pathlib import Path
import numpy as np, xgboost as xgb
R = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(R))
from pipeline.features import ts
m = json.load(open(R / "models/v2/meta.json"))
b = xgb.Booster({"nthread": 1}, model_file=str(R / "models/v2/model.json"))
rows = [json.loads(l) for l in open(R / "results/run2/features.jsonl") if '"split": "test"' in l and '"label": "benign"' in l]
s = 1 - b.predict(xgb.DMatrix(np.array([[r["x"][f] for f in m["features"]] for r in rows], dtype=np.float32), feature_names=m["features"]))[:, 0]
al = sorted((ts(r["t_eve"]), r["session"], r["src_ip"]) for r, z in zip(rows, s) if z >= m["threshold"])
last, naik = {}, defaultdict(int)
for t, sid, ip in al:
    if t - last.get((sid, ip), -1e9) >= 60: last[(sid, ip)] = t; naik[sid] += 1
ses = [json.loads(l) for l in open(R / "results/run2/sessions.jsonl")]
jam = sum(x["t_end"] - x["t_start"] for x in ses if x["split"] == "test") / 3600
out = {"benign_uji": len(rows), "alarm_palsu": len(al), "skor_maks": round(float(s.max()), 3), "skor>=0.9": int((s >= .9).sum()),
       "naik_ke_analis": sum(naik.values()), "hanya_dicatat": len(al) - sum(naik.values()), "per_sesi": dict(naik),
       "durasi_sesi_uji_jam": round(jam, 3), "naik_per_jam": round(sum(naik.values()) / jam, 1)}
json.dump(out, open(R / "results/run2/beban_analis.json", "w"), indent=2); print(json.dumps(out))
