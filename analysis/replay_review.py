"""Tinjauan luring: putar ulang flow mentah Suricata melalui fitur dan model yang sama.

1. Replikasi skor evaluasi asli (validasi cara putar ulang).
2. Riwayat sumber dikosongkan di awal tiap fase, untuk memisahkan sisa serangan lain.
3. Flow benign digeser waktunya ke setelah tiap serangan (simulasi, bukan tangkapan baru).
"""
import json, sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
import numpy as np, xgboost as xgb
root = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(root))
from pipeline.features import Extractor, ts
R = root / "results"
meta = json.loads((root / "models/v2/meta.json").read_text()); F, C, THR = meta["features"], meta["classes"], meta["threshold"]
bst = xgb.Booster(model_file=str(root / "models/v2/model.json"))
flows = []
for l in (R / "eve_flow.jsonl").open():
    e = json.loads(l)
    if e["src_ip"] == "172.30.0.10" or ":" in e["src_ip"]: continue
    flows.append(e)
ph = [p for p in json.loads((R / "eval_timeline.json").read_text()) if p["phase"] != "end"]
def score(xs):
    p = bst.predict(xgb.DMatrix(np.array([[x[f] for f in F] for x in xs], dtype=np.float32), feature_names=F))
    s = 1 - p[:, 0]; k = p[:, 1:].argmax(1) + 1
    return s, [C[i] if a >= THR else "benign" for i, a in zip(k, s)]
def summ(s, c): return {"flow": len(s), "alert": int((s >= THR).sum()), "skor>=0,9": int((s >= .9).sum()), "kelas": dict(Counter(c))}
byph = {p["phase"]: [e for e in flows if p["start"] - 1 <= ts(e["flow"]["end"]) <= p["end"]] for p in ph}
out = {}
# 1 replikasi
orig = [json.loads(l) for l in (R / "scored.jsonl").open()]
t0, t1 = min(ts(o["t_eve"]) for o in orig) , max(ts(o["t_eve"]) for o in orig)
best = None
for name, start in (("riwayat sejak 600 dtk sebelumnya", t0 - 600), ("riwayat kosong", t0)):
    ex = Extractor(); xs = []
    for e in flows:
        t = ts(e["timestamp"])
        if start <= t <= t1:
            x = ex(e)
            if t >= t0: xs.append((e, x))
    s, c = score([x for _, x in xs])
    n = min(len(s), len(orig))
    d = [abs(round(float(a), 4) - o["score"]) for a, o in zip(s, orig)]
    out["replikasi " + name] = {"flow": len(s), "asli": len(orig), "kelas_sama": sum(a == o["class"] for a, o in zip(c, orig)), "selisih_skor_maks": max(d)}
# 2 riwayat kosong
out["riwayat_kosong"] = {}
for k, v in byph.items():
    ex = Extractor(); out["riwayat_kosong"][k] = summ(*score([ex(e) for e in v]))
# 3 benign setelah serangan
iso = lambda t: datetime.fromisoformat(t)
def shift(e, d):
    e = json.loads(json.dumps(e)); e["timestamp"] = (iso(e["timestamp"]) + timedelta(seconds=d)).isoformat()
    for q in ("start", "end"): e["flow"][q] = (iso(e["flow"][q]) + timedelta(seconds=d)).isoformat()
    return e
out["benign_setelah_serangan"] = {}
b = byph["benign"]
for k in ("port_scan", "brute_force", "http_flood"):
    for gap in (10, 120, 400):
        ex = Extractor(); [ex(e) for e in byph[k]]
        d = max(ts(e["timestamp"]) for e in byph[k]) + gap - ts(b[0]["timestamp"])
        out["benign_setelah_serangan"][f"{k}+{gap}s"] = summ(*score([ex(shift(e, d)) for e in b]))
# demo blokir otomatis
au = [json.loads(l) for l in (R / "audit_auto.jsonl").open()]
blk = [a for a in au if a.get("action") == "block" and a.get("by") == "playbook"]
enf = [json.loads(l) for l in (R / "enforcer_auto.jsonl").open()]
if blk:
    a = blk[-1]; st = [ts(e["flow"]["start"]) for e in flows if a["t"] - 60 < ts(e["flow"]["start"]) <= a["t"]]
    eb = min(x["t"] for x in enf if x["event"] == "block" and x["alert_id"] == a["alert_id"])
    out["blokir_otomatis"] = {"jumlah": len(blk), "flow_pertama_ke_blokir_s": round(eb - min(st), 2), "keputusan_ke_iptables_s": round(eb - a["t"], 3), "skor": a["score"], "kelas": a["cls"]}
(R / "review_replay.json").write_text(json.dumps(out, indent=2, ensure_ascii=False))
print(json.dumps(out, indent=1, ensure_ascii=False))
