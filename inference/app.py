"""Lapisan 3: inferensi ancaman.

Satu model XGBoost multikelas memberi skor sekaligus penjelasan. Probabilitas
kelas memberi skor ancaman, dan TreeSHAP bawaan XGBoost memberi fitur kontributor
utama tanpa pustaka tambahan. Threshold diambil dari meta.json hasil pelatihan.
"""
import json, os, time
from pathlib import Path
import numpy as np, xgboost as xgb
from fastapi import FastAPI
from pydantic import BaseModel

d = Path("/app/models") / os.getenv("MODEL_VERSION", "v2")
meta = json.loads((d / "meta.json").read_text())
FEAT, CLS, THR = meta["features"], meta["classes"], meta["threshold"]
bst = xgb.Booster(model_file=str(d / "model.json"))
bst.set_param({"nthread": 1})
app = FastAPI(title="AI inference")


class Req(BaseModel):
    x: dict[str, float]


class BatchReq(BaseModel):
    xs: list[dict[str, float]]


def vec(x):
    return np.array([[float(x.get(f, 0.0)) for f in FEAT]], dtype=np.float32)


def mat(xs):
    return np.array([[float(x.get(f, 0.0)) for f in FEAT] for x in xs], dtype=np.float32)


@app.get("/health")
def health():
    return {"model": meta["version"], "threshold": THR, "classes": CLS}


@app.post("/score")
def score(q: Req):
    t = time.perf_counter()
    m = xgb.DMatrix(vec(q.x), feature_names=FEAT)
    p = bst.predict(m)[0]
    s = float(1.0 - p[0])
    k = int(np.argmax(p[1:]) + 1)
    alert = s >= THR
    out = {"threat_score": round(s, 4),
           "class": CLS[k] if alert else "benign",
           "is_alert": alert, "model": meta["version"], "top_features": [],
           "latency_ms": round((time.perf_counter() - t) * 1e3, 3)}
    if alert:
        c = bst.predict(m, pred_contribs=True)[0][k][:-1]
        order = np.argsort(-np.abs(c))[:5]
        out["top_features"] = [{"name": FEAT[i], "value": round(float(q.x.get(FEAT[i], 0.0)), 4),
                                "shap": round(float(c[i]), 4)} for i in order]
        out["latency_ms_xai"] = round((time.perf_counter() - t) * 1e3, 3)
    return out


@app.post("/score_batch")
def score_batch(q: BatchReq):
    """Skor seluruh batch dalam satu panggilan predict. TreeSHAP hanya untuk alert.

    Mengembalikan daftar hasil searah dengan xs, ditambah batch_infer_ms (durasi satu
    panggilan inferensi untuk seluruh batch) agar latensi inferensi dan latensi pipa
    dapat dilaporkan terpisah.
    """
    n = len(q.xs)
    if n == 0:
        return {"results": [], "batch_infer_ms": 0.0, "batch_size": 0}
    t = time.perf_counter()
    m = xgb.DMatrix(mat(q.xs), feature_names=FEAT)
    p = bst.predict(m)                         # satu panggilan untuk seluruh batch
    batch_ms = (time.perf_counter() - t) * 1e3
    s = 1.0 - p[:, 0]
    k = np.argmax(p[:, 1:], axis=1) + 1
    alert = s >= THR
    res = []
    alert_idx = [i for i in range(n) if bool(alert[i])]
    contribs = None
    if alert_idx:
        contribs = bst.predict(xgb.DMatrix(mat([q.xs[i] for i in alert_idx]), feature_names=FEAT),
                               pred_contribs=True)
    pos = 0
    for i in range(n):
        ki = int(k[i]); al = bool(alert[i])
        r = {"threat_score": round(float(s[i]), 4),
             "class": CLS[ki] if al else "benign", "is_alert": al,
             "model": meta["version"], "top_features": []}
        if al:
            c = contribs[pos][ki][:-1]; pos += 1
            order = np.argsort(-np.abs(c))[:5]
            r["top_features"] = [{"name": FEAT[j], "value": round(float(q.xs[i].get(FEAT[j], 0.0)), 4),
                                  "shap": round(float(c[j]), 4)} for j in order]
        res.append(r)
    return {"results": res, "batch_infer_ms": round(batch_ms, 3), "batch_size": n}
