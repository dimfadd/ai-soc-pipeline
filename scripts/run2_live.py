#!/usr/bin/env python3
"""Pengukuran operasional live run2 (dijalankan di dalam WSL, python3 stdlib).

Subperintah:
  latency <on|off>  ukur latensi pipa & inferensi dengan SCORE_BATCH on/off (dua lari
                    terpisah, tidak pernah bersamaan). Load banjir + scan + benign.
  response          respons SOAR: >=10 blokir otomatis dari keadaan bersih (MTTD/MTTR),
                    lalu uji whitelist, eskalasi, persetujuan (skrip), rollback.
                    Verifikasi iptables lewat kontainer enforcer.
  siem              satu sesi dengan Elasticsearch hidup; correlator mengindeks langsung.

Semua perintah menyala-ukur-matikan dalam satu invokasi.
"""
import json, os, subprocess, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "run2"
CF = ["-f", "compose.yml", "-f", "compose.run2.yml"]
CFS = ["-f", "compose.yml", "-f", "compose.run2.yml", "-f", "compose.siem.yml"]
FULL = ["target", "sensor", "redis", "ingest", "inference", "correlator", "soar", "enforcer"]
IPS = [f"172.30.2.{i}" for i in range(11, 17)]
def svc_of(ip): return f"g{int(ip.split('.')[-1]) - 10}"
def log(*a): print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)

def comp(*a, cf=CF, check=False, cap=False, timeout=None):
    return subprocess.run(["docker", "compose"] + cf + list(a), cwd=str(ROOT),
                          check=check, capture_output=cap, text=True, timeout=timeout)

def set_env(key, val):
    env = [l for l in (ROOT / ".env").read_text().splitlines()]
    env = [(f"{key}={val}") if l.startswith(key + "=") else l for l in env]
    if not any(l.startswith(key + "=") for l in env): env.append(f"{key}={val}")
    (ROOT / ".env").write_text("\n".join(env) + "\n")

def setmode(mode): set_env("SOAR_MODE", mode)

def gen(ip, cmd, env=None, cap=False, timeout=600):
    args = ["exec", "-T"]
    for k, v in (env or {}).items(): args += ["-e", f"{k}={v}"]
    return comp(*args, svc_of(ip), *cmd, cap=cap, timeout=timeout)

def wait_sensor(cf=CF, timeout=240):
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = comp("exec", "-T", "sensor", "sh", "-c",
                 "test -f /eve/eve.json && pgrep suricata >/dev/null && echo ok", cf=cf, cap=True, timeout=30)
        if "ok" in (r.stdout or ""): log(f"sensor siap {int(time.time()-t0)}s"); time.sleep(6); return
        time.sleep(3)
    log("PERINGATAN sensor belum konfirmasi siap")

def wait_health(url_svc="inference", path="/health", port=8000, timeout=90):
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = comp("exec", "-T", url_svc, "python", "-c",
                 f"import urllib.request;print(urllib.request.urlopen('http://localhost:{port}{path}').read().decode())",
                 cap=True, timeout=20)
        if r.returncode == 0 and r.stdout.strip(): log(f"{url_svc} sehat: {r.stdout.strip()[:80]}"); return
        time.sleep(3)
    log(f"PERINGATAN {url_svc} belum sehat")

def clear_state():
    comp("exec", "-T", "ingest", "sh", "-c",
         "rm -f /state/scored.jsonl /state/alerts.jsonl /state/audit.jsonl /state/enforcer.jsonl /state/fw_queue.jsonl", timeout=30)

def copyout(name, dst):
    r = comp("exec", "-T", "ingest", "cat", f"/state/{name}", cap=True, timeout=120)
    (OUT / dst).write_text(r.stdout or "")
    return sum(1 for _ in (r.stdout or "").splitlines() if _.strip())

def xlen_flows():
    r = comp("exec", "-T", "redis", "redis-cli", "XLEN", "flows", cap=True, timeout=30)
    try: return int((r.stdout or "0").strip())
    except Exception: return 0

def scored_count():
    r = comp("exec", "-T", "ingest", "sh", "-c", "wc -l < /state/scored.jsonl 2>/dev/null || echo 0",
             cap=True, timeout=30)
    try: return int((r.stdout or "0").strip())
    except Exception: return 0

def drain_until_idle(timeout=360, idle=10):
    """Ganti drain tetap: tunggu antrean correlator benar-benar kosong, yaitu jumlah flow
    dinilai (scored) tidak bertambah selama `idle` detik DAN sudah >= jumlah entri stream
    'flows' (semua flow habis dikonsumsi). Batas waktu `timeout` detik. Kembalikan
    (scored, flows_in_stream, sisa_antrean)."""
    t0 = time.time(); last = -1; last_change = time.time()
    while time.time() - t0 < timeout:
        n = scored_count(); xl = xlen_flows()
        if n != last:
            last = n; last_change = time.time()
        if n > 0 and n >= xl and (time.time() - last_change) >= idle:
            return n, xl, 0
        time.sleep(3)
    n = scored_count(); xl = xlen_flows()
    log(f"PERINGATAN drain batas waktu {timeout}s tercapai")
    return n, xl, max(0, xl - n)

# ---------------- latency ----------------
def cmd_latency(flag):
    batch = "1" if flag == "on" else "0"
    setmode("monitor")
    log(f"=== LATENCY SCORE_BATCH={batch} ===")
    comp("down", "-v", timeout=180)
    # suntik env SCORE_BATCH ke correlator lewat variabel environment compose
    set_env("SCORE_BATCH", batch)
    comp("up", "-d", *FULL, "g1", "g2", "g3", "g4", check=True, timeout=300)
    wait_sensor(); wait_health()
    clear_state()
    comp("up", "-d", "--force-recreate", "correlator", timeout=120)  # pastikan env terbaca
    time.sleep(4)
    log("load: banjir 2 IP + port scan + benign 1 IP (~75s)")
    import threading
    tasks = [
        (IPS[0], ["sh", "/lab/r2_flood.sh"], {"DUR": "60", "PAR": "14", "FILE": "f8.bin"}),
        (IPS[1], ["sh", "/lab/r2_flood.sh"], {"DUR": "60", "PAR": "10", "FILE": "f64.bin"}),
        (IPS[2], ["sh", "/lab/r2_portscan.sh"], {"PORTS": "1-2048", "TIMING": "T4"}),
        (IPS[3], ["python3", "/lab/r2_benign.py"], {"DUR": "70"}),
    ]
    ths = [threading.Thread(target=gen, args=(ip, c), kwargs={"env": e, "timeout": 200}) for ip, c, e in tasks]
    for t in ths: t.start()
    for t in ths: t.join()
    # tunggu sampai antrean kosong (bukan drain tetap) agar off & on setara penuh
    log("menunggu antrean correlator kosong (maks 6 menit)")
    scored_n, flows_in, remaining = drain_until_idle(timeout=360, idle=10)
    n = copyout("scored.jsonl", f"live_latency_{flag}.jsonl")
    # throughput dihitung dari waktu proses 't' di berkas hasil
    recs = [json.loads(l) for l in (OUT / f"live_latency_{flag}.jsonl").read_text().splitlines() if l.strip()]
    tproc = sorted(r["t"] for r in recs if r.get("t") is not None)
    thru = round(len(tproc) / (tproc[-1] - tproc[0]), 1) if len(tproc) > 1 and tproc[-1] > tproc[0] else None
    meta = {"flag": flag, "score_batch": batch, "flows_in_stream": flows_in, "scored": scored_n,
            "queue_remaining": remaining, "throughput_flow_per_s": thru,
            "beban": "2x http_flood(DUR60) + port_scan(1-2048,T4) + benign(DUR70), identik off/on"}
    (OUT / f"live_latency_{flag}_meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False))
    log(f"scored flow: {n} -> live_latency_{flag}.jsonl | meta: {json.dumps(meta, ensure_ascii=False)}")
    comp("down", timeout=180)
    log(f"=== LATENCY {flag} SELESAI ===")

# ---------------- response ----------------
def redis_cli(*args, cap=True):
    return comp("exec", "-T", "redis", "redis-cli", *args, cap=cap, timeout=30)

def soar_call(path, body=None):
    tok = next((l.split("=", 1)[1] for l in (ROOT / ".env").read_text().splitlines()
                if l.startswith("SOAR_TOKEN=")), "")
    py = ("import sys,urllib.request,json\n"
          "tok=sys.argv[1]; path=sys.argv[2]; body=sys.argv[3]\n"
          "h={'x-soar-token':tok}; data=None\n"
          "if body!='-': data=body.encode(); h['content-type']='application/json'\n"
          "req=urllib.request.Request('http://localhost:8100'+path,data=data,headers=h,method='POST' if data else 'GET')\n"
          "print(urllib.request.urlopen(req).read().decode())\n")
    r = comp("exec", "-T", "soar", "python", "-c", py, tok, path, (json.dumps(body) if body is not None else "-"),
             cap=True, timeout=30)
    return r.stdout.strip()

def redis_clear():
    for ip in IPS: redis_cli("del", f"blocked:{ip}"); redis_cli("del", f"pending_src:{ip}")
    redis_cli("del", "pending")
    out = redis_cli("--scan", "--pattern", "rate:*").stdout.split()
    for k in out:
        if k.strip(): redis_cli("del", k.strip())

def per_rep_clean():
    """Keadaan bersih per ulangan TANPA menghapus berkas log yang masih dibuka soar/enforcer.
    - flush iptables (via enforcer, satu-satunya yang punya biner iptables),
    - buat ulang ingest (Extractor/riwayat jendela per-IP bersih),
      correlator (penghitung alerts_60s & posisi stream bersih) dan
      enforcer (himpunan `active` di memori bersih) -> hindari bug inode-terhapus & active basi,
    - bersihkan kunci blocked/rate/pending di redis.
    Berkas log TIDAK dihapus; hasil disaring berdasar waktu mulai ulangan.
    """
    comp("exec", "-T", "enforcer", "iptables", "-F", "INPUT", timeout=30)
    redis_clear()
    comp("up", "-d", "--force-recreate", "ingest", "correlator", "enforcer", timeout=120)
    time.sleep(5)

def read_state(name):
    r = comp("exec", "-T", "ingest", "cat", f"/state/{name}", cap=True, timeout=60)
    return [json.loads(l) for l in (r.stdout or "").splitlines() if l.strip()]

def ts_iso(s):
    from datetime import datetime
    return datetime.fromisoformat(s).timestamp()

def measure_rep(cls, i, ip, cmd, env, g_timeout=120):
    """Satu ulangan auto-block dari keadaan bersih untuk kelas serangan `cls`.
    Simpan scored flow mentah ulangan ini + hitung MTTD/MTTR, durasi serangan, waktu blok
    relatif ke awal serangan, dan apakah serangan selesai sebelum blok aktif (Fix #3/#4)."""
    per_rep_clean()
    rep_start = time.time()
    log(f"[{cls}] rep {i}: dari {ip}")
    # Di mode enforce, setelah IP diblok koneksi berikut di-DROP sehingga generator (mis.
    # hydra) bisa menggantung. MTTD/MTTR hanya perlu alert+blok pertama, jadi batasi waktu
    # generator dan lanjutkan mengukur bila ia dihentikan.
    try:
        gen(ip, cmd, env, timeout=g_timeout)
    except subprocess.TimeoutExpired:
        log(f"  generator {cls} dihentikan pada {g_timeout}s (kemungkinan koneksi sudah diblok); lanjut ukur")
    time.sleep(10)   # beri waktu keputusan + penegakan
    scored = [s for s in read_state("scored.jsonl") if s.get("t", 0) >= rep_start - 0.5]
    enf = [e for e in read_state("enforcer.jsonl") if e.get("t", 0) >= rep_start - 0.5]
    mine = [s for s in scored if s["ip"] == ip]
    alerts = [s for s in mine if s.get("alert")]
    starts = [ts_iso(s["flow_start"]) for s in mine if s.get("flow_start")]
    ends = [ts_iso(s["flow_end"]) for s in mine if s.get("flow_end")]
    first_flow_start = min(starts, default=None)
    attack_end = max(ends, default=None)
    first_alert = min((s["t"] for s in alerts), default=None)
    blocks = [e for e in enf if e.get("event") == "block" and e.get("rc") == 0 and e.get("ip") == ip]
    first_block = min((e["t"] for e in blocks), default=None)
    lags = sorted(x for x in (ts_iso(s["t_eve"]) - ts_iso(s["flow_start"])
                              for s in mine if s.get("flow_start") and s.get("t_eve")) if x >= 0)
    # simpan scored mentah ulangan ini
    rawdir = OUT / "response_reps"; rawdir.mkdir(exist_ok=True)
    (rawdir / f"{cls}_rep{i:02d}_{ip.replace('.', '-')}.jsonl").write_text(
        "".join(json.dumps(s) + "\n" for s in mine))
    dur = round(attack_end - first_flow_start, 3) if (attack_end and first_flow_start) else None
    blk_rel = round(first_block - first_flow_start, 3) if (first_block and first_flow_start) else None
    finished_before = bool(attack_end is not None and first_block is not None and attack_end <= first_block)
    return {"rep": i, "kelas": cls, "ip": ip, "n_flow": len(mine), "n_alert": len(alerts),
            "mttd_s": round(first_alert - first_flow_start, 3) if (first_alert and first_flow_start) else None,
            "mttr_s": round(first_block - first_alert, 3) if (first_block and first_alert) else None,
            "suricata_publish_lag_median_s": round(lags[len(lags)//2], 3) if lags else None,
            "durasi_serangan_s": dur, "waktu_blokir_sejak_awal_serangan_s": blk_rel,
            "serangan_selesai_sebelum_blok": finished_before,
            "blocked": bool(blocks), "enforce_latency_s": min((e.get("latency_s") for e in blocks), default=None)}

def cmd_response():
    setmode("enforce")
    log("=== RESPONSE (10x auto-block, MTTD/MTTR, whitelist/eskalasi/persetujuan/rollback) ===")
    comp("down", "-v", timeout=180)
    set_env("SCORE_BATCH", "1")
    comp("up", "-d", *FULL, "g1", "g2", "g3", "g4", "g5", "g6", check=True, timeout=300)
    wait_sensor(); wait_health()
    clear_state()                 # satu kali di awal; sesudah ini berkas TIDAK dihapus lagi
    comp("up", "-d", "--force-recreate", "correlator", "soar", "enforcer", "ingest", timeout=120)
    time.sleep(5)
    # per kelas serangan, prosedur per_rep_clean yang sama; dilaporkan TERPISAH per kelas
    # tuple: (kelas, jumlah ulangan, perintah, env, batas waktu generator detik)
    plan = [
        ("port_scan", 10, ["sh", "/lab/r2_portscan.sh"], {"PORTS": "1-1024", "TIMING": "T4"}, 90),
        ("brute_force", 5, ["sh", "/lab/r2_brute.sh"], {"ACCOUNTS": "labuser postgres", "THREADS": "12"}, 60),
        ("http_flood", 5, ["sh", "/lab/r2_flood.sh"], {"DUR": "18", "PAR": "12", "FILE": "f64.bin"}, 50),
    ]
    reps_by_class = {}
    k = 0
    for cls, nrep, cmd, env, gto in plan:
        rl = []
        for j in range(nrep):
            ip = IPS[k % len(IPS)]; k += 1
            rep = measure_rep(cls, j + 1, ip, cmd, env, g_timeout=gto)
            log(f"  -> {rep}")
            rl.append(rep)
        reps_by_class[cls] = rl
    reps = [r for rl in reps_by_class.values() for r in rl]   # gabungan hanya untuk hitung total blok
    # verifikasi iptables aktif via enforcer (rep terakhir)
    ipt = comp("exec", "-T", "enforcer", "iptables", "-S", "INPUT", cap=True, timeout=30).stdout

    # --- uji whitelist: serang dari IP whitelist (tambahkan sementara) ---
    log("uji whitelist / eskalasi / persetujuan / rollback")
    # whitelist: 172.30.0.1 ada di policy; emulasi dengan memeriksa keputusan via webhook suppress
    # Sederhana & jujur: kirim alert buatan ke SOAR untuk tiap kasus.
    def fake_alert(ip, score, alerts60, aid):
        a = {"alert_id": aid, "src_pseudo": "src-uji", "classification": "port_scan",
             "threat_score": score, "alerts_60s": alerts60}
        return soar_call("/webhook", {"alert": a, "ip": ip})
    whitelist_res = fake_alert("172.30.0.1", 0.99, 5, "wl-test-0001")
    escalate_low = fake_alert("172.30.2.11", 0.99, 1, "esc-low-0001")   # alerts_60s < min -> escalate
    # eskalasi karena rate limit: kirim banyak auto-block cepat dari IP berbeda
    comp("exec", "-T", "enforcer", "iptables", "-F", "INPUT", timeout=30); redis_clear()
    rate_results = [fake_alert(f"172.30.3.{20+j}", 0.99, 5, f"rate-{j:02d}") for j in range(8)]
    # persetujuan analis atas satu yang eskalasi
    pend = soar_call("/pending")
    approve = rollback = None
    try:
        plist = json.loads(pend)
    except Exception:
        plist = []
    if plist:
        aid = plist[0]["alert_id"]
        approve = soar_call(f"/pending/{aid}", {"approve": True, "analyst": "analis-uji"})
        time.sleep(2)
        rollback = soar_call(f"/rollback/{aid}", {"approve": False, "analyst": "analis-uji"})
    ipt2 = comp("exec", "-T", "enforcer", "iptables", "-S", "INPUT", cap=True, timeout=30).stdout
    audit = read_state("audit.jsonl")
    enf_all = read_state("enforcer.jsonl")

    import statistics as st
    rng = lambda v: {"median": round(st.median(v), 3) if v else None,
                     "min": min(v) if v else None, "max": max(v) if v else None, "n": len(v)}
    def agg(rl):
        pick = lambda key: [r[key] for r in rl if r.get(key) is not None]
        return {"n_rep": len(rl), "jumlah_blokir_sukses": sum(1 for r in rl if r["blocked"]),
                "mttd_s": rng(pick("mttd_s")), "mttr_s": rng(pick("mttr_s")),
                "jeda_penerbitan_suricata_s": rng(pick("suricata_publish_lag_median_s")),
                "durasi_serangan_s": rng(pick("durasi_serangan_s")),
                "waktu_blokir_sejak_awal_serangan_s": rng(pick("waktu_blokir_sejak_awal_serangan_s")),
                "n_serangan_selesai_sebelum_blok": sum(1 for r in rl if r.get("serangan_selesai_sebelum_blok")),
                "reps": rl}
    summary = {
        "per_kelas": {cls: agg(rl) for cls, rl in reps_by_class.items()},
        "total_blokir_sukses": sum(1 for r in reps if r["blocked"]),
        "total_rep": len(reps),
        "mttd_s_definisi": "flow.start serangan pertama -> alert pertama (waktu deteksi)",
        "mttr_s_definisi": ("alert pertama -> aturan iptables aktif di enforcer; ini waktu RESPONS "
                            "OTOMATIS di lab, BELUM mencakup pemulihan layanan"),
        "catatan_per_kelas": ("durasi_serangan_s, waktu_blokir_sejak_awal_serangan_s dan "
                              "n_serangan_selesai_sebelum_blok memperlihatkan apakah blok menghentikan "
                              "serangan atau hanya mencegah aktivitas lanjutan dari IP tsb"),
        "whitelist": {"hasil": whitelist_res, "catatan": "serangan dari IP whitelist harus suppressed_whitelist"},
        "eskalasi_alerts60s_kurang": escalate_low,
        "eskalasi_rate_limit": rate_results,
        "persetujuan_analis (skrip)": approve,
        "rollback (skrip)": rollback,
        "iptables_setelah_10x": ipt.strip().splitlines(),
        "iptables_setelah_rollback": ipt2.strip().splitlines(),
        "catatan_persetujuan": "Persetujuan & rollback dijalankan oleh SKRIP uji, bukan analis manusia.",
    }
    (OUT / "soar_response.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False))
    (OUT / "soar_audit.jsonl").write_text("\n".join(json.dumps(a) for a in audit) + "\n")
    (OUT / "soar_enforcer.jsonl").write_text("\n".join(json.dumps(e) for e in enf_all) + "\n")
    comp("exec", "-T", "enforcer", "iptables", "-S", "INPUT", cap=True, timeout=30)
    (OUT / "iptables_target.txt").write_text(ipt2)
    log("ringkas respons per kelas: " + json.dumps(
        {cls: {"blok": a["jumlah_blokir_sukses"], "n": a["n_rep"], "mttd": a["mttd_s"]["median"],
               "mttr": a["mttr_s"]["median"], "selesai_sblm_blok": a["n_serangan_selesai_sebelum_blok"]}
         for cls, a in summary["per_kelas"].items()}, ensure_ascii=False))
    setmode("monitor")
    comp("down", timeout=180)
    log("=== RESPONSE SELESAI ===")

# ---------------- siem ----------------
def cmd_siem():
    setmode("monitor")
    log("=== SIEM: Elasticsearch hidup, correlator indeks langsung ===")
    comp("down", "-v", cf=CFS, timeout=200)
    set_env("SCORE_BATCH", "1")
    log("up ES (+Kibana) dulu")
    comp("up", "-d", "elasticsearch", cf=CFS, check=True, timeout=300)
    # tunggu ES sehat
    t0 = time.time()
    while time.time() - t0 < 180:
        r = comp("exec", "-T", "elasticsearch", "sh", "-c",
                 "curl -fs localhost:9200/_cluster/health || true", cf=CFS, cap=True, timeout=30)
        if '"status"' in (r.stdout or ""): log("ES sehat: " + r.stdout.strip()[:120]); break
        time.sleep(5)
    comp("up", "-d", *FULL, "g1", "g2", "g3", cf=CFS, check=True, timeout=300)
    wait_sensor(cf=CFS); wait_health()
    clear_state()
    comp("up", "-d", "--force-recreate", "correlator", cf=CFS, timeout=120)
    time.sleep(4)
    log("sesi: port scan + brute + benign (~60s)")
    import threading
    tasks = [(IPS[0], ["sh", "/lab/r2_portscan.sh"], {"PORTS": "1-1024"}),
             (IPS[1], ["sh", "/lab/r2_brute.sh"], {"ACCOUNTS": "labuser admin root", "THREADS": "12"}),
             (IPS[2], ["python3", "/lab/r2_benign.py"], {"DUR": "60"})]
    ths = [threading.Thread(target=gen, args=(ip, c), kwargs={"env": e, "timeout": 200}) for ip, c, e in tasks]
    for t in ths: t.start()
    for t in ths: t.join()
    log("drain 12s"); time.sleep(12)
    def es(path):
        r = comp("exec", "-T", "elasticsearch", "sh", "-c", f"curl -fs 'localhost:9200{path}'", cf=CFS, cap=True, timeout=30)
        return r.stdout.strip()
    counts = {"aisoc-alerts": es("/aisoc-alerts/_count"), "aisoc-flows": es("/aisoc-flows/_count")}
    sample = es("/aisoc-alerts/_search?size=3&sort=@timestamp:desc")
    (OUT / "siem_counts.json").write_text(json.dumps(counts, indent=2))
    (OUT / "siem_alerts_sample.json").write_text(sample)
    log("SIEM counts: " + json.dumps(counts, ensure_ascii=False))
    # coba Kibana bila sudah naik
    kb = comp("exec", "-T", "kibana", "sh", "-c", "curl -fs localhost:5601/api/status || true", cf=CFS, cap=True, timeout=30)
    (OUT / "siem_kibana_status.json").write_text(kb.stdout or "")
    log("Kibana status dicoba (lihat siem_kibana_status.json)")
    comp("down", cf=CFS, timeout=200)
    log("=== SIEM SELESAI ===")

if __name__ == "__main__":
    {"latency": lambda: cmd_latency(sys.argv[2]),
     "response": cmd_response, "siem": cmd_siem}[sys.argv[1]]()
