"""Bangun fitur berlabel run2 dari flow mentah + ground truth jendela nyata.

Prinsip:
- Label berdasar src_ip + waktu MULAI flow (flow.start), bukan label global Redis dan
  bukan waktu proses. Tiap flow dicocokkan ke aktivitas ground truth (sesi, IP, jendela
  [t_start, t_end]) yang terekam orkestrator.
- Fitur jendela dihitung dengan Extractor BARU per sesi, memproses seluruh flow sesi itu
  berurut waktu emit (seperti pipeline live), sehingga tidak ada kebocoran riwayat antar
  sesi dan "flood tanpa riwayat" benar-benar tanpa riwayat.
- Flow yang tidak bisa dilabeli (di luar semua jendela, atau IP tak dikenal) DIHITUNG dan
  dilaporkan, tidak dibuang diam-diam.

Masukan: results/run2/{A,B,C,D,E}_eve_flow.jsonl, ground_truth.jsonl, sessions.jsonl,
plan.json. Batch E (rantai dalam IP yang sama) WAJIB ikut: sesi latih/validasi/uji
berantai ada di sana, dan meta.json menyatakan train = batch A + sesi latih E.
Keluaran: results/run2/features.jsonl (satu baris per flow berlabel) + build_report.json

Pemeriksaan yang menggagalkan build (assert), supaya tidak ada sesi yang hilang diam-diam:
- setiap batch yang terdaftar di plan.json harus punya berkas {batch}_eve_flow.jsonl;
- setiap sesi di sessions.jsonl harus menghasilkan minimal satu flow berlabel.
"""
import json, sys
from collections import Counter, defaultdict
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
from pipeline.features import Extractor, ts, V2
OUT = ROOT / "results" / "run2"
MARGIN = 4.0   # toleransi detik di tepi jendela

def load_jsonl(p):
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []

def main():
    sessions = load_jsonl(OUT / "sessions.jsonl")
    gt = load_jsonl(OUT / "ground_truth.jsonl")
    # indeks aktivitas per (session, ip)
    acts = defaultdict(list)
    for g in gt:
        acts[(g["session"], g["src_ip"])].append(g)
    sess_by_id = {s["id"]: s for s in sessions}

    # batch yang direncanakan diambil dari plan.json (A..E); tiap berkasnya wajib ada
    plan = json.loads((OUT / "plan.json").read_text())
    planned_batches = list(plan.get("batches", {}).keys()) or ["A", "B", "C", "D", "E"]
    # kumpulkan semua flow dari semua batch rencana, termasuk E (rantai)
    flows = []
    for batch in planned_batches:
        p = OUT / f"{batch}_eve_flow.jsonl"
        assert p.exists(), f"berkas batch {batch} tidak ada: {p} (rencana memuat batch {batch})"
        for l in load_jsonl(p):
            flows.append(l)
    # saring seperti live: buang IPv6 dan IP target
    flows = [e for e in flows if e.get("src_ip") and ":" not in e["src_ip"] and e["src_ip"] != "172.30.0.10"]

    def assign_session(e):
        t = ts(e["flow"]["start"])
        for s in sessions:
            if s["t_start"] - MARGIN <= t <= s["t_end"] + MARGIN:
                return s["id"]
        return None

    def label_of(sid, e):
        t = ts(e["flow"]["start"]); ip = e["src_ip"]
        cands = acts.get((sid, ip), [])
        # cocok dalam jendela (tanpa margin dulu, lalu dengan margin)
        for a in cands:
            if a["t_start"] <= t <= a["t_end"]:
                return a["label"], a.get("note", ""), a.get("after", "")
        best = None
        for a in cands:
            if a["t_start"] - MARGIN <= t <= a["t_end"] + MARGIN:
                best = a
        return (best["label"], best.get("note", ""), best.get("after", "")) if best else (None, None, None)

    # kelompokkan flow per sesi
    per_sess = defaultdict(list)
    no_session = 0
    for e in flows:
        sid = assign_session(e)
        if sid is None:
            no_session += 1
        else:
            per_sess[sid].append(e)

    rows, unlabeled = [], 0
    unl_by_ip = Counter()
    label_counts = Counter()
    split_label = defaultdict(Counter)
    per_sess_label = defaultdict(Counter)   # jumlah flow berlabel per sesi (+ rincian kelas)
    for sid, es in per_sess.items():
        s = sess_by_id.get(sid)
        if not s:
            continue
        split = s["split"]; skind = s.get("kind", "base")
        es.sort(key=lambda e: ts(e["timestamp"]))   # urut waktu emit, seperti live
        ex = Extractor()
        for e in es:
            x = ex(e)                                 # perbarui jendela untuk SEMUA flow
            lab, note, after = label_of(sid, e)
            if lab is None:
                unlabeled += 1; unl_by_ip[e["src_ip"]] += 1
                continue
            rows.append({"session": sid, "split": split, "session_kind": skind,
                         "src_ip": e["src_ip"], "label": lab, "note": note, "after": after,
                         "flow_start": e["flow"]["start"], "t_eve": e["timestamp"],
                         "x": {k: x[k] for k in V2}})
            label_counts[lab] += 1
            split_label[split][lab] += 1
            per_sess_label[sid][lab] += 1

    (OUT / "features.jsonl").open("w").write("".join(json.dumps(r) + "\n" for r in rows))

    # jumlah flow berlabel per sesi untuk SEMUA sesi di sessions.jsonl (0 bila tidak ada)
    flow_berlabel_per_sesi = {}
    for s in sessions:
        c = per_sess_label.get(s["id"], Counter())
        flow_berlabel_per_sesi[s["id"]] = {"split": s.get("split"), "kind": s.get("kind", "base"),
                                           "flow_berlabel": int(sum(c.values())), "per_kelas": dict(c)}
    # assert: tidak boleh ada sesi dengan nol flow berlabel (sesi hilang tanpa error)
    kosong = [sid for sid, v in flow_berlabel_per_sesi.items() if v["flow_berlabel"] == 0]
    assert not kosong, (f"sesi dengan NOL flow berlabel (kemungkinan batch/flow hilang): {kosong}. "
                        f"Sesi yang ada: {[s['id'] for s in sessions]}")

    report = {
        "total_flow_mentah_IPv4_nontarget": len(flows),
        "batch_dipakai": planned_batches,
        "flow_tanpa_sesi (antar-sesi/gap)": no_session,
        "flow_tanpa_label_dalam_sesi": unlabeled,
        "flow_tak_terlabeli_per_ip": dict(unl_by_ip),
        "flow_berlabel": len(rows),
        "per_label": dict(label_counts),
        "per_split_label": {k: dict(v) for k, v in split_label.items()},
        "flow_berlabel_per_sesi": flow_berlabel_per_sesi,
        "sesi": [s["id"] for s in sessions]}
    (OUT / "build_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(json.dumps(report, indent=2, ensure_ascii=False))

if __name__ == "__main__":
    main()
