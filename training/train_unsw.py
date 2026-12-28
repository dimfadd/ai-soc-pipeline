"""Tolok ukur luring pada UNSW-NB15 dengan dua set fitur.

Berkas unduhan bernama testing-set justru berisi 175.341 baris. Skrip memilih
data latih dari jumlah barisnya, sesuai pembagian resmi, supaya tidak tertukar.
"""
import json, sys, time
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

root = Path(__file__).resolve().parents[1]
data = Path(sys.argv[1]) if len(sys.argv) > 1 else root.parent / "dataset"
frames = sorted((pd.read_csv(f, encoding="utf-8-sig") for f in data.glob("UNSW_NB15_*-set.csv")), key=len)
test, train = frames
assert (len(train), len(test)) == (175341, 82332), "bukan pembagian resmi UNSW-NB15"

def flow_features(d):
    """Hanya kolom yang bisa dihitung dari event flow Suricata."""
    x = pd.DataFrame({k: d[k].astype(float) for k in ["dur", "spkts", "dpkts", "sbytes", "dbytes"]})
    x["smean"] = x.sbytes / x.spkts.clip(lower=1)
    x["dmean"] = x.dbytes / x.dpkts.clip(lower=1)
    x["byte_ratio"] = x.sbytes / (x.sbytes + x.dbytes).clip(lower=1)
    x["no_reply"] = (x.dpkts == 0).astype(float)
    for p in ["tcp", "udp"]: x["is_" + p] = (d.proto == p).astype(float)
    for s in ["http", "ssh", "dns"]: x["svc_" + s] = (d.service == s).astype(float)
    return x

def all_features(d):
    x = d.drop(columns=["id", "label", "attack_cat"]).copy()
    for c in ["proto", "service", "state"]:
        x[c] = pd.Categorical(x[c], categories=cats[c]).codes
    return x.astype(float)

cats = {c: sorted(train[c].unique()) for c in ["proto", "service", "state"]}
cols = [c for c in train.columns if c not in ("id",)]
dup = test[cols].merge(train[cols].drop_duplicates(), how="inner", on=cols).shape[0]
out = {"n_train": len(train), "n_test": len(test), "attack_ratio_train": float(train.label.mean()),
       "attack_ratio_test": float(test.label.mean()),
       "train_duplicates": int(train[cols].duplicated().sum()), "test_rows_also_in_train": int(dup), "results": []}
for fs, fn in [("semua fitur", all_features), ("fitur Suricata", flow_features)]:
    X, Xt, y, yt = fn(train), fn(test), train.label.values, test.label.values
    A, V, a, v = train_test_split(X, y, test_size=.2, random_state=42, stratify=y)
    for name, m in [("Logistic Regression", make_pipeline(StandardScaler(), LogisticRegression(max_iter=300))),
                    ("Random Forest", RandomForestClassifier(80, min_samples_leaf=3, n_jobs=4, random_state=42)),
                    ("XGBoost", XGBClassifier(n_estimators=200, max_depth=6, learning_rate=.15, subsample=.8,
                                              tree_method="hist", n_jobs=4, random_state=42))]:
        t = time.time(); m.fit(A, a)
        # ambang dipilih di data validasi pada FPR 5%, lalu dipakai apa adanya di data uji
        thr = float(np.quantile(m.predict_proba(V)[:, 1][v == 0], .95))
        s = m.predict_proba(Xt)[:, 1]
        for tn_, th in [("0.5", .5), ("FPR5 validasi", thr)]:
            tn, fp, fn_, tp = confusion_matrix(yt, s >= th).ravel()
            P, R = tp / (tp + fp), tp / (tp + fn_)
            out["results"].append(dict(features=fs, n_features=X.shape[1], model=name, threshold=tn_, thr=round(th, 4),
                 precision=P, recall=R, f1=2 * P * R / (P + R), fpr=fp / (fp + tn), auc=roc_auc_score(yt, s)))
        print(fs, name, round(time.time() - t, 1), "dtk", {k: (round(q, 4) if isinstance(q, float) else q) for k, q in out["results"][-2].items() if k in ("precision", "recall", "f1", "fpr", "auc")}, flush=True)
        if fs == "fitur Suricata" and name == "XGBoost":
            (root / "models").mkdir(exist_ok=True); m.save_model(root / "models" / "unsw_flow.json")
(root / "results").mkdir(exist_ok=True)
(root / "results" / "unsw_benchmark.json").write_text(json.dumps(out, indent=2))
print({k: v for k, v in out.items() if k != "results"})
