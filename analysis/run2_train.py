"""Latih + bandingkan set fitur di VALIDASI, pilih model & threshold, lalu BEKUKAN.

Kandidat:
  xgb_flow : XGBoost, fitur flow saja (tanpa jendela)
  xgb_v1   : XGBoost, flow + jendela 60s
  xgb_v2   : XGBoost, flow + jendela 60s + 600s
  base_lr  : baseline sederhana, regresi logistik multinomial pada fitur v2

Aturan: model dilatih di split TRAIN, threshold ancaman dipilih di split VAL pada FPR
benign ~5%, dan pemilihan kandidat HANYA berdasar skor validasi (macro-F1). Setelah
dibekukan, data uji TIDAK pernah dipakai di sini.

Pembekuan dijalankan SEKALI. XGBoost terpilih DAN baseline logreg sama-sama dibekukan
(baseline lewat joblib) berikut threshold dan sha256 masing-masing, supaya keduanya bisa
dinilai di data uji yang sama sebagai pembanding tanpa dilatih ulang.

Mode:
  python analysis/run2_train.py           -> bekukan model (XGB + baseline) + frozen_model.json
  python analysis/run2_train.py --repro    -> latih ulang ke models/run2_repro/ (TIDAK menyentuh
                                              model beku), bandingkan sha256 ke frozen_model.json

Keluaran beku: models/v2/{model.json,meta.json,baseline_lr.joblib} (dipakai layanan
inferensi live) + salinan di models/run2/, results/run2/{val_comparison.json,frozen_model.json}.
"""
import json, sys, hashlib, datetime
from pathlib import Path
import numpy as np, pandas as pd, joblib
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import precision_recall_fscore_support, confusion_matrix
from xgboost import XGBClassifier
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
from pipeline.features import FLOW, V1, V2

CLASSES = ["benign", "port_scan", "brute_force", "http_flood"]
FPR_TARGET = 0.05
SEED = 42
OUT = ROOT / "results" / "run2"
SETS = {"flow": FLOW, "v1": V1, "v2": V2}

def load():
    rows = [json.loads(l) for l in (OUT / "features.jsonl").read_text().splitlines() if l.strip()]
    rows = [r for r in rows if r["label"] in CLASSES]
    df = pd.DataFrame([{**r["x"], "label": r["label"], "split": r["split"],
                        "session": r["session"]} for r in rows])
    return df

def xy(df, feats):
    X = df[feats].astype(float).values
    y = df["label"].map(CLASSES.index).values
    return X, y

def eval_threshold(proba_val, yval, proba_eval, yeval):
    sval = 1.0 - proba_val[:, 0]
    thr = float(np.quantile(sval[yval == 0], 1 - FPR_TARGET)) if (yval == 0).any() else 0.5
    s = 1.0 - proba_eval[:, 0]
    pred = np.where(s >= thr, proba_eval[:, 1:].argmax(1) + 1, 0)
    P, R, F, _ = precision_recall_fscore_support(yeval, pred, labels=range(len(CLASSES)), zero_division=0)
    macro_f1 = float(np.mean(F))
    fpr = float((pred[yeval == 0] != 0).mean()) if (yeval == 0).any() else None
    rec_attack = float((pred[yeval != 0] != 0).mean()) if (yeval != 0).any() else None
    return thr, macro_f1, fpr, rec_attack, pred

def _run(repro=False):
    df = load()
    tr, va = df[df.split == "train"], df[df.split == "val"]
    print("jumlah baris:", {k: int((df.split == k).sum()) for k in ["train", "val", "test"]})
    print("train per kelas:\n", tr.label.value_counts().to_string())
    print("val per kelas:\n", va.label.value_counts().to_string())
    assert len(tr) > 200 and len(va) > 50, "data latih/validasi terlalu sedikit"

    # cap kelas mayoritas HANYA di train agar tidak mendominasi
    CAP = 3000
    trb = tr.groupby("label", group_keys=False).apply(
        lambda g: g.sample(min(len(g), CAP), random_state=SEED)).reset_index(drop=True)

    results = {}
    frozen = {}
    for name, feats in SETS.items():
        Xtr, ytr = xy(trb, feats); Xva, yva = xy(va, feats)
        m = XGBClassifier(objective="multi:softprob", num_class=len(CLASSES), n_estimators=250,
                          max_depth=6, learning_rate=.15, subsample=.8, colsample_bytree=.8,
                          tree_method="hist", n_jobs=4, random_state=SEED, eval_metric="mlogloss")
        m.fit(Xtr, ytr)
        pva = m.predict_proba(Xva)
        thr, mf1, fpr, rec, _ = eval_threshold(pva, yva, pva, yva)
        results[f"xgb_{name}"] = {"features": name, "n_feat": len(feats), "threshold": round(thr, 5),
                                  "val_macro_f1": round(mf1, 4), "val_fpr": round(fpr, 4) if fpr is not None else None,
                                  "val_recall_attack": round(rec, 4) if rec is not None else None}
        frozen[f"xgb_{name}"] = (m, feats, thr)

    # baseline sederhana: regresi logistik pada v2
    Xtr, ytr = xy(trb, V2); Xva, yva = xy(va, V2)
    lr = make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, C=1.0, random_state=SEED))
    lr.fit(Xtr, ytr)
    pva = lr.predict_proba(Xva)
    thr_lr, mf1, fpr, rec, _ = eval_threshold(pva, yva, pva, yva)
    results["base_lr"] = {"features": "v2", "model": "logreg", "threshold": round(thr_lr, 5),
                          "val_macro_f1": round(mf1, 4), "val_fpr": round(fpr, 4) if fpr is not None else None,
                          "val_recall_attack": round(rec, 4) if rec is not None else None}

    # pemilihan: macro-F1 validasi tertinggi di antara XGB (baseline hanya pembanding)
    xgb_keys = [k for k in results if k.startswith("xgb_")]
    best = max(xgb_keys, key=lambda k: results[k]["val_macro_f1"])
    m, feats, thr = frozen[best]
    print("\nperbandingan validasi:")
    for k, v in results.items():
        print(" ", k, v)
    print("TERPILIH:", best)

    comp = {"fpr_target": FPR_TARGET, "seed": SEED, "kandidat": results, "terpilih": best,
            "catatan": "Model & threshold dipilih hanya dari validasi; data uji tidak disentuh di sini."}
    (OUT / "val_comparison.json").write_text(json.dumps(comp, indent=2, ensure_ascii=False))

    # peringatan bila baseline mengungguli XGBoost terpilih di validasi (dilaporkan apa adanya)
    if results["base_lr"]["val_macro_f1"] > results[best]["val_macro_f1"]:
        print(f"CATATAN: baseline logreg (val_macro_f1={results['base_lr']['val_macro_f1']}) "
              f"MENGUNGGULI XGBoost terpilih ({results[best]['val_macro_f1']}) di validasi.")
        comp["baseline_mengungguli_xgb_di_validasi"] = True
        (OUT / "val_comparison.json").write_text(json.dumps(comp, indent=2, ensure_ascii=False))

    # ---- tulis model + hitung sha256 ke direktori tujuan ----
    def write_models(dirs):
        shas = {}
        for d in dirs:
            d.mkdir(parents=True, exist_ok=True)
            m.get_booster().save_model(str(d / "model.json"))
            joblib.dump(lr, d / "baseline_lr.joblib")
        d0 = dirs[0]
        shas["xgb"] = hashlib.sha256((d0 / "model.json").read_bytes()).hexdigest()
        shas["baseline_lr"] = hashlib.sha256((d0 / "baseline_lr.joblib").read_bytes()).hexdigest()
        return shas

    feature_set = [k for k, v in SETS.items() if v == feats][0]

    if repro:
        # cek reproduksi: tulis ke direktori terpisah, JANGAN sentuh model beku
        rd = ROOT / "models" / "run2_repro"
        shas = write_models([rd])
        fz = json.loads((OUT / "frozen_model.json").read_text()) if (OUT / "frozen_model.json").exists() else {}
        ok_xgb = shas["xgb"] == fz.get("model_sha256")
        ok_lr = shas["baseline_lr"] == fz.get("baseline", {}).get("sha256")
        print("=== CEK REPRODUKSI (tidak mengubah model beku) ===")
        print(" XGB      sha repro:", shas["xgb"][:16], "| beku:", str(fz.get('model_sha256'))[:16], "| cocok:", ok_xgb)
        print(" baseline sha repro:", shas["baseline_lr"][:16], "| beku:",
              str(fz.get('baseline', {}).get('sha256'))[:16], "| cocok:", ok_lr)
        (OUT / "repro_check.json").write_text(json.dumps(
            {"xgb_sha256_repro": shas["xgb"], "xgb_cocok": ok_xgb,
             "baseline_sha256_repro": shas["baseline_lr"], "baseline_cocok": ok_lr,
             "dibandingkan_dengan": "frozen_model.json"}, indent=2, ensure_ascii=False))
        return

    # ---- PEMBEKUAN resmi (sekali): models/v2 (live) + models/run2 ----
    shas = write_models([ROOT / "models" / "v2", ROOT / "models" / "run2"])
    sha, sha_lr = shas["xgb"], shas["baseline_lr"]
    frozen_at = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    meta = {"version": "run2", "selected": best, "features": feats, "classes": CLASSES,
            "threshold": round(thr, 5), "feature_set": feature_set,
            "seed": SEED, "fpr_target": FPR_TARGET, "model_sha256": sha, "frozen_at": frozen_at,
            "baseline": {"model": "logreg_v2", "features": V2, "threshold": round(thr_lr, 5),
                         "file": "baseline_lr.joblib", "sha256": sha_lr},
            "train_splits": "train (batch A + sesi latih E)", "val_splits": "val (batch B + sesi val E)"}
    for d in (ROOT / "models" / "v2", ROOT / "models" / "run2"):
        (d / "meta.json").write_text(json.dumps(meta, indent=2))
    (OUT / "frozen_model.json").write_text(json.dumps(
        {"model_sha256": sha, "frozen_at": frozen_at, "selected": best, "feature_set": feature_set,
         "threshold": meta["threshold"], "seed": SEED,
         "baseline": {"model": "logreg_v2", "threshold": round(thr_lr, 5), "sha256": sha_lr,
                      "file": "baseline_lr.joblib"}}, indent=2))
    print("model beku ->", ROOT / "models" / "v2", "xgb sha256:", sha[:16], "beku:", frozen_at)
    print("baseline beku -> baseline_lr.joblib sha256:", sha_lr[:16], "threshold:", round(thr_lr, 5))
    print("meta:", json.dumps(meta))

def main(repro=False):
    _run(repro=repro)

if __name__ == "__main__":
    main(repro=("--repro" in sys.argv))
