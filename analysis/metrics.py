"""Driver metrik run2: HITUNG ULANG semua angka turunan dari data mentah tersimpan.

Satu perintah:  python analysis/metrics.py
Berurutan menjalankan:
  1. run2_build  : bangun fitur berlabel dari flow mentah + ground truth (waktu flow,
                   bukan waktu proses -> memperbaiki bug #3 run1 yang membuang 7.013 flow).
  2. run2_train  : bandingkan set fitur di VALIDASI, pilih model & threshold, bekukan.
  3. run2_metrics: metrik deteksi per kelas & per sesi di UJI (Wilson 95%, confusion,
                   FPR benign serentak/sesudah serangan, evasion).
  4. run2_replay : uji riwayat kosong & benign-sesudah-serangan pada model beku.
  5. ringkas latensi pipa vs inferensi (sebelum/sesudah batch) dari lari live.
Semuanya deterministik (seed tetap), jadi angka dapat dihitung ulang persis.

Catatan: pelatihan di sini deterministik sehingga satu perintah mereproduksi model beku
dan seluruh metrik. Angka operasional SOAR/SIEM diukur live dan dibaca dari berkasnya.
"""
import json, sys, statistics as st
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
OUT = ROOT / "results" / "run2"

def pct(v, q):
    if not v: return None
    v = sorted(v); i = min(len(v) - 1, int(len(v) * q))
    return round(v[i], 3)

def summ(v):
    return {"n": len(v), "median": round(st.median(v), 3) if v else None,
            "p95": pct(v, .95), "maks": round(max(v), 3) if v else None,
            "rata2": round(st.mean(v), 3) if v else None} if v else {"n": 0}

def latency_summary():
    res = {}
    for flag in ("off", "on"):
        p = OUT / f"live_latency_{flag}.jsonl"
        if not p.exists():
            res[flag] = {"catatan": "belum ada lari"}; continue
        recs = [json.loads(l) for l in p.read_text().splitlines() if l.strip()]
        meta_p = OUT / f"live_latency_{flag}_meta.json"
        meta = json.loads(meta_p.read_text()) if meta_p.exists() else {}
        tproc = sorted(r["t"] for r in recs if r.get("t") is not None)
        thru = round(len(tproc) / (tproc[-1] - tproc[0]), 1) if len(tproc) > 1 and tproc[-1] > tproc[0] else None
        res[flag] = {"flow": len(recs),
                     "pipeline_ms": summ([r["pipeline_ms"] for r in recs if r.get("pipeline_ms") is not None]),
                     # inferensi per-flow (share) vs per-batch (total panggilan) dilaporkan TERPISAH
                     "inferensi_per_flow_ms": summ([r["inference_ms"] for r in recs if r.get("inference_ms") is not None]),
                     "inferensi_per_batch_ms": summ([r["batch_infer_ms"] for r in recs if r.get("batch_infer_ms") is not None]),
                     "batch_size": summ([r["batch_size"] for r in recs if r.get("batch_size") is not None]),
                     "throughput_flow_per_s": thru or meta.get("throughput_flow_per_s"),
                     "flows_in_stream": meta.get("flows_in_stream"), "scored": meta.get("scored"),
                     "queue_remaining": meta.get("queue_remaining"), "beban": meta.get("beban")}
    (OUT / "latency_summary.json").write_text(json.dumps(res, indent=2, ensure_ascii=False))
    return res

def main(refreeze=False):
    import run2_build, run2_train, run2_metrics, run2_replay
    print("\n########## 1. BANGUN FITUR ##########")
    run2_build.main()
    # Pembekuan dijalankan SEKALI. Bila model beku + frozen_model.json sudah ada, langkah
    # latih dilewati supaya frozen_at dan sha256 tidak tertimpa setiap kali metrik dihitung.
    frozen = (ROOT / "models" / "v2" / "model.json").exists() and (OUT / "frozen_model.json").exists()
    if frozen and not refreeze:
        fz = json.loads((OUT / "frozen_model.json").read_text())
        print("\n########## 2. LATIH DILEWATI: model sudah beku ##########")
        print("   sha256:", fz.get("model_sha256", "?")[:16], "beku:", fz.get("frozen_at"))
        print("   (pakai --refreeze untuk membekukan ulang; cek reproduksi: run2_train.py --repro)")
    else:
        print("\n########## 2. LATIH + PILIH DI VALIDASI + BEKUKAN (sekali) ##########")
        run2_train.main()
    print("\n########## 3. METRIK DETEKSI (UJI) — verifikasi sha256 model beku ##########")
    run2_metrics.main()
    print("\n########## 4. REPLAY (riwayat kosong & benign sesudah serangan) ##########")
    run2_replay.main()
    print("\n########## 5. RINGKAS LATENSI (pipa vs inferensi, sebelum/sesudah batch) ##########")
    print(json.dumps(latency_summary(), indent=2, ensure_ascii=False))
    print("\nSELESAI. Berkas: build_report.json, val_comparison.json, metrics.json, "
          "replay_review.json, latency_summary.json di results/run2/")

if __name__ == "__main__":
    # izinkan import modul analysis/* sebagai modul puncak
    sys.path.insert(0, str(ROOT / "analysis"))
    main(refreeze=("--refreeze" in sys.argv))
