"""Uji ulang riwayat kosong & benign-sesudah-serangan pada model BEKU run2.

Dihitung dari features.jsonl (fitur jendela per-IP sudah benar). Dilaporkan PER SPLIT,
dengan TEST sebagai hasil utama (data latih hanya pembanding, tidak dipakai sebagai
hasil). Penamaan jujur: "riwayat_minim" = N flow awal (riwayat kecil, belum tentu nol);
"riwayat_nol" = flow yang fitur jendelanya benar-benar kosong (flows_600s<=1).

Keluaran: results/run2/replay_review.json
"""
import json, sys
from collections import defaultdict
from pathlib import Path
import numpy as np, xgboost as xgb
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
from pipeline.features import ts
OUT = ROOT / "results" / "run2"
CLASSES = ["benign", "port_scan", "brute_force", "http_flood"]
ATK = ("port_scan", "brute_force", "http_flood")

def main():
    meta = json.loads((ROOT / "models" / "v2" / "meta.json").read_text())
    feats, thr = meta["features"], meta["threshold"]
    bst = xgb.Booster(model_file=str(ROOT / "models" / "v2" / "model.json"))
    rows = [json.loads(l) for l in (OUT / "features.jsonl").read_text().splitlines() if l.strip()]

    def score(rs):
        X = np.array([[r["x"][f] for f in feats] for r in rs], dtype=np.float32)
        p = bst.predict(xgb.DMatrix(X, feature_names=feats))
        s = 1.0 - p[:, 0]; pred = np.where(s >= thr, p[:, 1:].argmax(1) + 1, 0)
        return s, pred

    def summ(rs):
        if not rs: return {"flow": 0}
        s, pred = score(rs)
        return {"flow": len(rs), "alert": int((s >= thr).sum()), "skor>=0.9": int((s >= .9).sum()),
                "kelas": {CLASSES[i]: int((pred == i).sum()) for i in range(len(CLASSES)) if (pred == i).any()}}

    def gt_attacker_ips():
        gt = [json.loads(l) for l in (OUT / "ground_truth.jsonl").read_text().splitlines() if l.strip()]
        d = defaultdict(set)
        for g in gt:
            if g["label"] != "benign": d[g["session"]].add(g["src_ip"])
        return d
    atk_ips = gt_attacker_ips()

    def per_split(split):
        rs = [r for r in rows if r["split"] == split]
        out = {}
        # 1a. riwayat minim: N flow awal tiap (sesi,ip,serangan)
        N = 12
        grp = defaultdict(list)
        for r in rs:
            if r["label"] in ATK:
                grp[(r["session"], r["src_ip"], r["label"])].append(r)
        minim = defaultdict(list)
        for (sid, ip, lab), g in grp.items():
            g.sort(key=lambda r: ts(r["t_eve"])); minim[lab] += g[:N]
        out["riwayat_minim_flow_awal (N=%d per IP)" % N] = {lab: summ(g) for lab, g in minim.items()}
        # 1b. riwayat benar-benar nol (flows_600s<=1)
        nol = defaultdict(list)
        for r in rs:
            if r["label"] in ATK and r["x"].get("flows_600s", 99) <= 1:
                nol[r["label"]].append(r)
        out["riwayat_nol (flows_600s<=1)"] = {lab: summ(g) for lab, g in nol.items()}
        # 2. benign sesudah serangan IP sama, dipecah per jenis pendahulu
        cont = [r for r in rs if r.get("note") == "benign_sesudah_serangan_IP_sama"]
        by_prev = defaultdict(list)
        for r in cont: by_prev[r.get("after") or "tak_tercatat"].append(r)
        out["benign_sesudah_serangan_IP_sama"] = {"total": summ(cont),
            "per_pendahulu": {k: summ(v) for k, v in by_prev.items()}}
        # 3. benign IP bersih (IP yang tidak pernah menyerang di sesinya)
        clean = [r for r in rs if r["label"] == "benign" and r["src_ip"] not in atk_ips.get(r["session"], set())]
        out["benign_IP_bersih"] = summ(clean)
        return out

    report = {"model": meta.get("version"), "feature_set": meta.get("feature_set"), "threshold": thr,
              "HASIL_UTAMA_test": per_split("test"),
              "pembanding_val": per_split("val"),
              "pembanding_train": per_split("train")}
    (OUT / "replay_review.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(json.dumps(report["HASIL_UTAMA_test"], indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
