"""Metrik deteksi run2 dari model BEKU atas data UJI (dan evasion).

Skor direplikasi persis seperti layanan inferensi: skor = 1 - P(benign); bila >= threshold
kelas = argmax P(kelas serangan), selain itu benign. Ground truth dari label per flow
(src_ip + flow.start). Laporan: per kelas & per sesi (precision/recall/F1), FPR dengan
interval Wilson 95%, confusion matrix, FPR benign yang serentak dengan atau sesudah
serangan (termasuk dari IP yang sama), serta deteksi evasion (slow scan / slow brute).

Model beku diverifikasi dulu: sha256 model.json (dan baseline joblib) harus cocok dengan
frozen_model.json, kalau tidak metrik dibatalkan (bukti model benar-benar beku).

Baseline logreg beku dinilai di UJI yang SAMA sebagai pembanding (pemilihan tetap dari
validasi). Selain angka per flow, dilaporkan juga metrik PER AKTIVITAS ground truth
(sesi + IP + jendela): untuk serangan -> terdeteksi atau tidak, jumlah flow sampai alert
pertama, detik dari t_start ke flow alert pertama, dan Wilson 95% pada tingkat aktivitas;
untuk benign -> berapa aktivitas yang punya minimal satu FP. Berlaku untuk uji dan evasion.

Keluaran: results/run2/metrics.json
"""
import json, math, sys, hashlib
from collections import defaultdict, Counter
from pathlib import Path
import numpy as np, xgboost as xgb, joblib
from sklearn.metrics import precision_recall_fscore_support, confusion_matrix
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
from pipeline.features import ts
OUT = ROOT / "results" / "run2"
CLASSES = ["benign", "port_scan", "brute_force", "http_flood"]
# label evasion di ground truth -> indeks kelas serangan yang diharapkan model keluarkan
EVASION_EXPECT = {"evasion_slow_scan": 1, "evasion_slow_brute": 2}
MARGIN = 4.0   # toleransi detik di tepi jendela aktivitas (sama seperti run2_build)

def median(v):
    v = sorted(v)
    return round(v[len(v)//2], 3) if v else None

def wilson(k, n, z=1.96):
    if n == 0: return [None, None]
    p = k / n; d = 1 + z*z/n
    c = (p + z*z/(2*n)) / d
    h = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n)) / d
    return [round(max(0, c-h), 4), round(min(1, c+h), 4)]

def load_rows():
    return [json.loads(l) for l in (OUT / "features.jsonl").read_text().splitlines() if l.strip()]

def earliest_attack_per_session():
    gt = [json.loads(l) for l in (OUT / "ground_truth.jsonl").read_text().splitlines() if l.strip()]
    first = {}
    for g in gt:
        if g["label"] not in ("benign",):
            first[g["session"]] = min(first.get(g["session"], 1e18), g["t_start"])
    return first

def score(model, feats, thr, X):
    p = model.predict(xgb.DMatrix(X, feature_names=feats))
    s = 1.0 - p[:, 0]
    pred = np.where(s >= thr, p[:, 1:].argmax(1) + 1, 0)
    return s, pred

def block(ytrue, pred, label):
    P, R, F, _ = precision_recall_fscore_support(ytrue, pred, labels=range(len(CLASSES)), zero_division=0)
    per = []
    for i, c in enumerate(CLASSES):
        n = int((ytrue == i).sum())
        per.append({"kelas": c, "precision": round(float(P[i]), 4), "recall": round(float(R[i]), 4),
                    "f1": round(float(F[i]), 4), "support": n})
    nb = int((ytrue == 0).sum()); fp = int(((ytrue == 0) & (pred != 0)).sum())
    out = {"label": label, "n": int(len(ytrue)), "per_kelas": per,
           "confusion": confusion_matrix(ytrue, pred, labels=range(len(CLASSES))).tolist(),
           "benign_fp": fp, "benign_n": nb, "fpr": round(fp/nb, 4) if nb else None,
           "fpr_wilson95": wilson(fp, nb)}
    # recall deteksi (alert apa pun) per serangan + akurasi kelas
    det = {}
    for i, c in enumerate(CLASSES):
        if i == 0: continue
        m = ytrue == i; n = int(m.sum())
        if not n: continue
        alert = int((pred[m] != 0).sum()); correct = int((pred[m] == i).sum())
        det[c] = {"flow": n, "terdeteksi_alert": alert, "recall_deteksi": round(alert/n, 4),
                  "recall_wilson95": wilson(alert, n), "kelas_benar": correct,
                  "akurasi_kelas": round(correct/alert, 4) if alert else None}
    out["deteksi_per_serangan"] = det
    return out

def score_lr(lr, feats_lr, thr_lr, X):
    p = lr.predict_proba(X)
    s = 1.0 - p[:, 0]
    pred = np.where(s >= thr_lr, p[:, 1:].argmax(1) + 1, 0)
    return s, pred

def main():
    meta = json.loads((ROOT / "models" / "v2" / "meta.json").read_text())
    feats, thr = meta["features"], meta["threshold"]
    # --- verifikasi model benar-benar beku: sha256 harus cocok dengan frozen_model.json ---
    fz = json.loads((OUT / "frozen_model.json").read_text())
    cur_sha = hashlib.sha256((ROOT / "models" / "v2" / "model.json").read_bytes()).hexdigest()
    assert cur_sha == fz["model_sha256"], (
        f"sha256 model TIDAK cocok dengan frozen_model.json (beku {fz.get('frozen_at')}): "
        f"live={cur_sha[:16]} vs beku={fz['model_sha256'][:16]}. Model berubah sejak dibekukan; "
        f"metrik dibatalkan. Bekukan ulang dengan run2_train.py bila memang disengaja.")
    bst = xgb.Booster(model_file=str(ROOT / "models" / "v2" / "model.json"))
    # baseline beku (pembanding pada uji yang sama) bila ada.
    # joblib.load hanya atas artefak kita sendiri yang dibekukan run2_train; sha256-nya
    # diverifikasi dulu terhadap frozen_model.json agar tidak memuat berkas yang berubah.
    base = meta.get("baseline"); lr = None
    bpath = (ROOT / "models" / "v2" / base["file"]) if base else None
    if base and bpath.exists():
        bsha = hashlib.sha256(bpath.read_bytes()).hexdigest()
        exp = fz.get("baseline", {}).get("sha256")
        assert bsha == exp, (f"sha256 baseline tidak cocok dengan frozen_model.json: "
                             f"live={bsha[:16]} vs beku={str(exp)[:16]}; metrik dibatalkan.")
        lr = joblib.load(bpath)
    rows = load_rows()
    first_atk = earliest_attack_per_session()

    def mat(rs):
        X = np.array([[r["x"][f] for f in feats] for r in rs], dtype=np.float32)
        y = np.array([CLASSES.index(r["label"]) for r in rs])
        return X, y

    report = {"model": meta, "threshold": thr}

    # --- UJI (test) ---
    test = [r for r in rows if r["split"] == "test" and r["label"] in CLASSES]
    Xt, yt = mat(test)
    st, pt = score(bst, feats, thr, Xt)
    report["uji_keseluruhan"] = block(yt, pt, "uji_keseluruhan")
    report["uji_keseluruhan"]["target_benign>=1000"] = {"benign_flow_uji": int((yt == 0).sum()),
        "tercapai": bool((yt == 0).sum() >= 1000)}

    # --- baseline logreg beku: dinilai di UJI yang SAMA, murni pembanding ---
    if lr is not None:
        fl = base["features"]; thr_lr = base["threshold"]
        Xl = np.array([[r["x"][f] for f in fl] for r in test], dtype=np.float32)
        _, pl = score_lr(lr, fl, thr_lr, Xl)
        report["uji_baseline_logreg"] = block(yt, pl, "uji_baseline_logreg")
        report["uji_baseline_logreg"]["threshold"] = thr_lr
        report["uji_baseline_logreg"]["catatan"] = "Baseline logreg beku; pemilihan model tetap dari validasi."

    # per sesi uji
    per_sess = {}
    for sid in sorted({r["session"] for r in test}):
        rs = [r for r in test if r["session"] == sid]
        X, y = mat(rs); s, p = score(bst, feats, thr, X)
        per_sess[sid] = block(y, p, sid)
    report["uji_per_sesi"] = per_sess

    # pisahkan sesi DASAR vs BERANTAI (rantai dalam IP yang sama)
    for kind in ("base", "chain"):
        rs = [r for r in test if r.get("session_kind", "base") == kind]
        if rs:
            X, y = mat(rs); s, p = score(bst, feats, thr, X)
            report[f"uji_sesi_{'dasar' if kind=='base' else 'berantai'}"] = block(y, p, kind)

    # --- FPR benign: keseluruhan vs serentak/sesudah serangan vs IP sama ---
    ben = [(r, p) for r, p in zip(test, pt) if r["label"] == "benign"]
    def fpr_subset(items):
        n = len(items); fp = sum(1 for _, p in items if p != 0)
        return {"n": n, "fp": fp, "fpr": round(fp/n, 4) if n else None, "wilson95": wilson(fp, n)}
    after = [(r, p) for r, p in ben if r["session"] in first_atk and ts(r["flow_start"]) >= first_atk[r["session"]]]
    same_ip = [(r, p) for r, p in ben if r.get("note") == "benign_sesudah_serangan_IP_sama"]
    # pecah benign-sesudah-serangan-IP-sama per JENIS pendahulu (scan/brute/flood)
    by_prev = defaultdict(list)
    for r, p in same_ip:
        by_prev[r.get("after") or "tak_tercatat"].append((r, p))
    report["fpr_benign"] = {"semua_benign_uji": fpr_subset(ben),
                            "serentak_atau_sesudah_serangan": fpr_subset(after),
                            "sesudah_serangan_IP_sama": fpr_subset(same_ip),
                            "sesudah_serangan_IP_sama_per_pendahulu":
                                {k: fpr_subset(v) for k, v in sorted(by_prev.items())}}

    # --- evasion (dari model beku) ---
    ev = {}
    for lab, exp in EVASION_EXPECT.items():
        rs = [r for r in rows if r["label"] == lab]
        if not rs:
            ev[lab] = {"flow": 0, "catatan": "tidak ada flow"}; continue
        X = np.array([[r["x"][f] for f in feats] for r in rs], dtype=np.float32)
        s, p = score(bst, feats, thr, X)
        alert = int((p != 0).sum()); correct = int((p == exp).sum())
        ev[lab] = {"flow": len(rs), "target>=50": bool(len(rs) >= 50),
                   "terdeteksi_alert": alert, "recall_deteksi": round(alert/len(rs), 4),
                   "recall_wilson95": wilson(alert, len(rs)),
                   "kelas_benar": correct, "akurasi_kelas": round(correct/alert, 4) if alert else None,
                   "distribusi_kelas": {CLASSES[i]: int((p == i).sum()) for i in range(len(CLASSES))}}
    report["evasion"] = ev

    # --- METRIK PER AKTIVITAS GROUND TRUTH (sesi + IP + jendela) ---
    # Flow dalam satu serangan berkorelasi, jadi Wilson per-flow menganggap flow bebas
    # (terlalu sempit). Di sini unit analisisnya AKTIVITAS: satu serangan = satu unit.
    gt_all = [json.loads(l) for l in (OUT / "ground_truth.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    acts_idx = defaultdict(list)
    for g in gt_all:
        acts_idx[(g["session"], g["src_ip"])].append(g)

    # konstanta kebijakan SOAR untuk PROYEKSI LURING "dicatat vs diblokir"
    # (angka block resmi berasal dari lari live `response`; ini hanya proyeksi dari skor beku)
    pol = json.loads((ROOT / "soar" / "policy.json").read_text())
    BLOCK_S = pol["block_score"]; BLOCK_N = pol["block_min_alerts_60s"]

    def soar_block_flow(fl):
        """fl: list (t, pred, score) terurut. Kembalikan indeks (1-based) & detik relatif
        flow pertama yang MEMICU auto-block sesuai policy.json: threat_score>=block_score
        DAN jumlah alert (pred!=0) dari sumber ini dalam 60s terakhir >= block_min_alerts.
        None bila tidak pernah memicu (hanya dicatat/eskalasi)."""
        alert_t = []
        for i, (t, p, s) in enumerate(fl, 1):
            if p != 0:
                alert_t.append(t)
                alert_t = [x for x in alert_t if x >= t - 60.0]
                if s >= BLOCK_S and len(alert_t) >= BLOCK_N:
                    return i, t
        return None, None

    def per_activity(triples):
        """triples: list (row, pred, score). Satu aktivitas GT = satu unit; cocokkan flow
        ke aktivitas lewat (sesi, IP, label, jendela [t_start-M, t_end+M])."""
        byname = defaultdict(list)
        sess_present = set()
        for r, p, s in triples:
            byname[(r["session"], r["src_ip"])].append((ts(r["flow_start"]), int(p), float(s), r["label"]))
            sess_present.add(r["session"])
        atk = defaultdict(list); ben = []
        for (sid, ip), al in acts_idx.items():
            if sid not in sess_present:
                continue
            flows_si = byname.get((sid, ip), [])
            for a in al:
                lab = a["label"]; t0 = a["t_start"]; t1 = a["t_end"]
                fl = sorted((t, p, s) for (t, p, s, L) in flows_si if L == lab and t0 - MARGIN <= t <= t1 + MARGIN)
                bidx, bt = soar_block_flow(fl)
                if lab == "benign":
                    fp = sum(1 for _, p, _ in fl if p != 0)
                    ben.append({"session": sid, "ip": ip, "n_flow": len(fl), "fp": fp, "ada_fp": fp > 0,
                                "akan_diblokir": bidx is not None, "note": a.get("note", ""),
                                "after": a.get("after", "")})
                else:
                    first_idx = first_det = None
                    for i, (t, p, s) in enumerate(fl, 1):
                        if p != 0:
                            first_idx = i; first_det = round(t - t0, 3); break
                    atk[lab].append({"session": sid, "ip": ip, "n_flow": len(fl),
                                     "terdeteksi": first_idx is not None,
                                     "flow_ke_alert": first_idx, "detik_ke_alert": first_det,
                                     "akan_diblokir": bidx is not None,
                                     "detik_ke_block": round(bt - t0, 3) if bt is not None else None})
        atk_agg = {}
        for lab, al in sorted(atk.items()):
            det = [x for x in al if x["terdeteksi"]]
            blk = [x for x in al if x["akan_diblokir"]]
            atk_agg[lab] = {"n_aktivitas": len(al), "n_terdeteksi": len(det),
                            "rasio_deteksi_aktivitas": round(len(det)/len(al), 4) if al else None,
                            "deteksi_wilson95": wilson(len(det), len(al)),
                            "median_flow_ke_alert_pertama": median([x["flow_ke_alert"] for x in det]),
                            "median_detik_ke_alert_pertama": median([x["detik_ke_alert"] for x in det]),
                            "n_akan_diblokir_proyeksi": len(blk),
                            "median_detik_ke_block_proyeksi": median([x["detik_ke_block"] for x in blk]),
                            "aktivitas": al}
        n_fp = sum(1 for x in ben if x["ada_fp"]); n_blk = sum(1 for x in ben if x["akan_diblokir"])
        ben_agg = {"n_aktivitas": len(ben), "n_aktivitas_dengan_FP": n_fp,
                   "n_aktivitas_akan_diblokir_proyeksi": n_blk,
                   "n_aktivitas_hanya_dicatat_proyeksi": n_fp - n_blk,
                   "total_flow": sum(x["n_flow"] for x in ben), "aktivitas": ben}
        return {"kebijakan_soar": {"block_score": BLOCK_S, "block_min_alerts_60s": BLOCK_N,
                "catatan": "proyeksi luring dari skor beku; angka block resmi dari lari live response"},
                "serangan_per_kelas": atk_agg, "benign_per_aktivitas": ben_agg}

    report["per_aktivitas_uji"] = per_activity(list(zip(test, pt, st)))
    evr = [r for r in rows if r.get("split") == "evasion"]
    if evr:
        Xe = np.array([[r["x"][f] for f in feats] for r in evr], dtype=np.float32)
        se, pe = score(bst, feats, thr, Xe)
        report["per_aktivitas_evasion"] = per_activity(list(zip(evr, pe, se)))

    (OUT / "metrics.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    # ringkas ke layar
    print("=== UJI keseluruhan ===")
    print(" n:", report["uji_keseluruhan"]["n"], "benign uji:", report["uji_keseluruhan"]["target_benign>=1000"])
    for c in report["uji_keseluruhan"]["per_kelas"]: print("  ", c)
    print(" FPR:", report["uji_keseluruhan"]["fpr"], "Wilson", report["uji_keseluruhan"]["fpr_wilson95"])
    print(" deteksi:", json.dumps(report["uji_keseluruhan"]["deteksi_per_serangan"], ensure_ascii=False))
    if "uji_baseline_logreg" in report:
        bl = report["uji_baseline_logreg"]
        print("=== baseline logreg (pembanding, uji sama) === FPR:", bl["fpr"],
              "deteksi:", json.dumps(bl["deteksi_per_serangan"], ensure_ascii=False))
    print("=== FPR benign ===", json.dumps(report["fpr_benign"], ensure_ascii=False))
    print("=== evasion ===", json.dumps(report["evasion"], ensure_ascii=False))
    print("=== per aktivitas (uji) serangan ===",
          json.dumps({k: {kk: v[kk] for kk in ("n_aktivitas", "n_terdeteksi", "rasio_deteksi_aktivitas",
                      "median_flow_ke_alert_pertama", "median_detik_ke_alert_pertama")}
                      for k, v in report["per_aktivitas_uji"]["serangan_per_kelas"].items()}, ensure_ascii=False))
    print("    benign per aktivitas (uji):",
          {k: report["per_aktivitas_uji"]["benign_per_aktivitas"][k]
           for k in ("n_aktivitas", "n_aktivitas_dengan_FP", "n_aktivitas_akan_diblokir_proyeksi",
                     "n_aktivitas_hanya_dicatat_proyeksi", "total_flow")})
    if "per_aktivitas_evasion" in report:
        print("=== per aktivitas (evasion) ===",
              json.dumps({k: {kk: v[kk] for kk in ("n_aktivitas", "n_terdeteksi", "rasio_deteksi_aktivitas",
                          "median_flow_ke_alert_pertama", "median_detik_ke_alert_pertama")}
                          for k, v in report["per_aktivitas_evasion"]["serangan_per_kelas"].items()}, ensure_ascii=False))

if __name__ == "__main__":
    main()
