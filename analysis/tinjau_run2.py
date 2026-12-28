"""Tinjauan mandiri run2: label dan metrik dihitung ulang dari flow mentah.

Tidak memakai run2_build maupun run2_metrics. Model terpilih hanya memakai fitur flow,
jadi fitur jendela tidak dihitung. Satu thread agar tidak membebani uji live.
"""
import json, sys, hashlib
from collections import Counter, defaultdict
from pathlib import Path
import numpy as np, xgboost as xgb
R = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(R))
from pipeline.features import flow_features, FLOW, ts
O = R / "results" / "run2"; C = ["benign", "port_scan", "brute_force", "http_flood"]
L = lambda p: [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
meta = json.load(open(R / "models/v2/meta.json")); fz = json.load(open(O / "frozen_model.json"))
assert set(meta["features"]) <= set(FLOW)
sha = hashlib.sha256((R / "models/v2/model.json").read_bytes()).hexdigest()
print("sha cocok:", sha == fz["model_sha256"], "| fitur:", meta["features"], "| ambang:", meta["threshold"])
bst = xgb.Booster({"nthread": 1}, model_file=str(R / "models/v2/model.json"))
S = L(O / "sessions.jsonl"); G = L(O / "ground_truth.jsonl")
GI = defaultdict(list)
for g in G: GI[(g["session"], g["src_ip"])].append(g)
rows = []
for b in "CDE":
    fl = [e for e in L(O / f"{b}_eve_flow.jsonl") if ":" not in e["src_ip"] and e["src_ip"] != "172.30.0.10"]
    for s in S:
        if s["split"] not in ("test", "evasion"): continue
        es = [e for e in fl if s["t_start"] - 4 <= ts(e["flow"]["start"]) <= s["t_end"] + 4]
        es.sort(key=lambda e: ts(e["timestamp"]))
        for e in es:
            x = flow_features(e); t = ts(e["flow"]["start"]); lab = None
            for m in (0, 4):
                k = [g for g in GI[(s["id"], e["src_ip"])] if g["t_start"] - m <= t <= g["t_end"] + m]
                if k: lab = k[0 if m == 0 else -1]; break
            rows.append((s, lab, e, x))
X = np.array([[r[3][f] for f in meta["features"]] for r in rows], dtype=np.float32)
p = bst.predict(xgb.DMatrix(X, feature_names=meta["features"])); sc = 1 - p[:, 0]
pr = np.where(sc >= meta["threshold"], p[:, 1:].argmax(1) + 1, 0)
print("tak berlabel:", sum(r[1] is None for r in rows))
cm = defaultdict(Counter)
for r, q in zip(rows, pr): cm[(r[0]["split"], r[1]["label"])][C[q]] += 1
for k, v in cm.items(): print(k, dict(v))
print("\nFP benign uji per (proto,port tujuan,app,state):")
tot, fp, eks = Counter(), Counter(), {}
for r, q, z in zip(rows, pr, sc):
    if r[0]["split"] == "test" and r[1]["label"] == "benign":
        e = r[2]; k = (e.get("proto"), e.get("dest_port"), e.get("app_proto"), e["flow"].get("state"))
        tot[k] += 1
        if q: fp[k] += 1; eks.setdefault(k, (C[q], round(float(z), 3), {f: r[3][f] for f in meta["features"]}))
for k, n in tot.most_common(14): print(k, f"{fp[k]}/{n}", eks.get(k, "")if fp[k] else "")
print("\nskor FP kuantil:", np.quantile([z for r, q, z in zip(rows, pr, sc) if r[0]["split"] == "test" and r[1]["label"] == "benign" and q], [0, .25, .5, .75, 1]).round(4))
print("\nsebaran serangan uji:")
at = Counter()
for r in rows:
    if r[1]["label"] != "benign": e = r[2]; at[(r[1]["label"], e.get("app_proto"), e["flow"].get("state"), e.get("dest_port") if r[1]["label"][-4:] != "scan" else "*")] += 1
for k, n in at.most_common(14): print(k, n)
print("\nkepentingan (gain):", sorted(((k, round(v, 1)) for k, v in bst.get_score(importance_type="gain").items()), key=lambda t: -t[1]))

print("\nsapuan ambang pada uji (hanya sensitivitas, bukan pemilihan):")
yt = np.array([C.index(r[1]["label"]) if r[1]["label"] in C else -1 for r in rows]); ev = yt == -1
for a in (meta["threshold"], .01, .1, .5, .9, .99):
    b, atk = yt == 0, yt > 0
    print(a, "FP", int((sc[b] >= a).sum()), "/", int(b.sum()), "| lolos", int((sc[atk] < a).sum()), "/", int(atk.sum()),
          "| evasion lolos", int((sc[ev] < a).sum()), "/", int(ev.sum()))
