"""Latih model langsung dari tangkapan lab berlabel.

Masukan: collect.jsonl hasil kolektor (satu flow per baris, berisi vektor fitur dan
label jenis lalu lintas). Model multikelas XGBoost dilatih pada fitur jendela V2 yang
sama persis dengan yang dihitung jalur langsung, sehingga model cocok dengan lalu
lintas yang akan dinilainya. Threshold ancaman dipilih di data validasi pada tingkat
positif palsu sekitar lima persen, lalu dipakai apa adanya di data uji.

Keluaran: models/v2/model.json (booster) dan models/v2/meta.json. Metrik per kelas
dicetak dan disimpan ke results/live_holdout.json sebagai bukti.
"""
import json, sys
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.metrics import precision_recall_fscore_support, confusion_matrix
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pipeline.features import SETS

CLASSES = ["benign", "port_scan", "brute_force", "http_flood"]
root = Path(__file__).resolve().parents[1]
src = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "results" / "collect.jsonl"
feats = SETS["v2"]

rows = [json.loads(l) for l in src.read_text().splitlines() if l.strip()]
df = pd.DataFrame([{**r["x"], "label": r["label"]} for r in rows])
df = df[df.label.isin(CLASSES)].reset_index(drop=True)
print("jumlah flow per kelas (sebelum seimbang):")
print(df.label.value_counts().to_string())
# Batasi kelas mayoritas agar tidak mendominasi, benign dipertahankan penuh.
CAP = 2000
df = df.groupby("label", group_keys=False).apply(
    lambda g: g.sample(min(len(g), CAP), random_state=42)).reset_index(drop=True)
print("sesudah seimbang:")
print(df.label.value_counts().to_string())
assert len(df) > 200 and df.label.nunique() >= 3, "data lab terlalu sedikit untuk dilatih"

X = df[feats].astype(float).values
y = df.label.map(CLASSES.index).values
Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=.3, random_state=42, stratify=y)
Xtr, Xval, ytr, yval = train_test_split(Xtr, ytr, test_size=.2, random_state=42, stratify=ytr)

m = XGBClassifier(objective="multi:softprob", num_class=len(CLASSES), n_estimators=250,
                  max_depth=6, learning_rate=.15, subsample=.8, colsample_bytree=.8,
                  tree_method="hist", n_jobs=4, random_state=42, eval_metric="mlogloss")
m.fit(Xtr, ytr)

# threshold skor ancaman (1 - P(benign)) pada FPR 5% di data validasi
sval = 1.0 - m.predict_proba(Xval)[:, 0]
thr = float(np.quantile(sval[yval == 0], .95))

ste = 1.0 - m.predict_proba(Xte)[:, 0]
proba = m.predict_proba(Xte)
pred = np.where(ste >= thr, proba[:, 1:].argmax(1) + 1, 0)

P, R, F, _ = precision_recall_fscore_support(yte, pred, labels=range(len(CLASSES)), zero_division=0)
benign_mask = yte == 0
fpr = float((pred[benign_mask] != 0).mean())
report = {"threshold": round(thr, 4), "n_test": int(len(yte)), "fpr_overall": round(fpr, 4),
          "per_class": [{"class": CLASSES[i], "precision": round(float(P[i]), 4),
                         "recall": round(float(R[i]), 4), "f1": round(float(F[i]), 4),
                         "support": int((yte == i).sum())} for i in range(len(CLASSES))],
          "confusion": confusion_matrix(yte, pred, labels=range(len(CLASSES))).tolist()}
for c in report["per_class"]:
    print(c)
print("FPR keseluruhan:", report["fpr_overall"], "threshold:", report["threshold"])

d = root / "models" / "v2"; d.mkdir(parents=True, exist_ok=True)
m.get_booster().save_model(str(d / "model.json"))
(d / "meta.json").write_text(json.dumps(
    {"version": "v2", "features": feats, "classes": CLASSES, "threshold": round(thr, 4)}, indent=2))
(root / "results").mkdir(exist_ok=True)
(root / "results" / "live_holdout.json").write_text(json.dumps(report, indent=2))
print("model tersimpan di", d)
