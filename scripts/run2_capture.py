#!/usr/bin/env python3
"""Orkestrator penangkap data run2 (dijalankan di dalam WSL, python3 stdlib saja).

Satu invokasi = satu batch penuh: nyalakan stack tangkap bersih -> jalankan tiap sesi
(benign bersamaan dengan serangan, peran per IP) sambil mencatat ground truth jendela
NYATA tiap aktivitas -> ekspor flow mentah Suricata -> matikan stack. Tidak bergantung
kontainer bertahan antar-panggilan wsl.exe.

Pakai: python3 scripts/run2_capture.py <BATCH>   (BATCH = A|B|C|D)
"""
import json, os, subprocess, sys, threading, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "run2"
PLAN = json.loads((OUT / "plan.json").read_text())
CF = ["-f", "compose.yml", "-f", "compose.run2.yml"]
GEN_SVCS = ["target", "sensor", "g1", "g2", "g3", "g4", "g5", "g6"]
CMD = {"benign": ["python3", "/lab/r2_benign.py"],
       "port_scan": ["sh", "/lab/r2_portscan.sh"],
       "brute_force": ["sh", "/lab/r2_brute.sh"],
       "http_flood": ["sh", "/lab/r2_flood.sh"],
       "slow_scan": ["sh", "/lab/r2_slow_scan.sh"],
       "slow_brute": ["python3", "/lab/r2_slow_brute.py"]}
LABEL = {"benign": "benign", "port_scan": "port_scan", "brute_force": "brute_force",
         "http_flood": "http_flood", "slow_scan": "evasion_slow_scan",
         "slow_brute": "evasion_slow_brute"}

def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)

def compose(*args, check=True, capture=False, timeout=None):
    cmd = ["docker", "compose"] + CF + list(args)
    return subprocess.run(cmd, cwd=str(ROOT), check=check,
                          capture_output=capture, text=True, timeout=timeout)

def svc_of(ip):
    return f"g{int(ip.split('.')[-1]) - 10}"

GT = []           # ground truth seluruh batch
GT_LOCK = threading.Lock()

def run_activity(ip, act, sess, split):
    svc = svc_of(ip)
    gen = act["gen"]
    env_args = []
    for k, v in act.get("params", {}).items():
        env_args += ["-e", f"{k}={v}"]
    t0 = time.time()
    try:
        r = compose("exec", "-T", *env_args, svc, *CMD[gen], check=False,
                    capture=True, timeout=1500)
        tail = (r.stdout or "").strip().splitlines()[-1:] or [""]
        log(f"  {sess}/{ip}/{gen} selesai ({time.time()-t0:.0f}s): {tail[0][:80]}")
    except subprocess.TimeoutExpired:
        log(f"  {sess}/{ip}/{gen} TIMEOUT 1500s")
    t1 = time.time()
    with GT_LOCK:
        GT.append({"session": sess, "split": split, "src_ip": ip, "label": LABEL[gen],
                   "gen": gen, "t_start": round(t0, 3), "t_end": round(t1, 3),
                   "params": act.get("params", {}), "note": act.get("note", ""),
                   "after": act.get("after", "")})

def run_ip(ip, spec, sess, split):
    time.sleep(spec.get("delay", 0))
    for act in spec["activities"]:
        run_activity(ip, act, sess, split)

def wait_sensor(timeout=240):
    log("menunggu sensor Suricata siap...")
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = compose("exec", "-T", "sensor", "sh", "-c",
                    "test -f /eve/eve.json && pgrep suricata >/dev/null && echo ok",
                    check=False, capture=True, timeout=30)
        if "ok" in (r.stdout or ""):
            log(f"sensor siap ({time.time()-t0:.0f}s)")
            time.sleep(8)   # beri jeda agar penangkapan stabil
            return True
        time.sleep(3)
    log("PERINGATAN: sensor belum terkonfirmasi siap")
    return False

def export_flows(batch):
    dst = OUT / f"{batch}_eve_flow.jsonl"
    log(f"ekspor flow mentah -> {dst.name}")
    with open(dst, "w") as f:
        r = compose("exec", "-T", "sensor", "sh", "-c",
                    "grep -F '\"event_type\":\"flow\"' /eve/eve.json || true",
                    check=False, capture=True, timeout=300)
        f.write(r.stdout or "")
    n = sum(1 for _ in open(dst))
    log(f"flow terekspor: {n}")
    return n

def main():
    batch = sys.argv[1]
    bd = PLAN["batches"][batch]
    split = bd["split"]   # split tingkat-batch; sesi rantai (E) punya split sendiri per sesi
    log(f"=== BATCH {batch} ({split}) : {len(bd['sessions'])} sesi ===")
    log("down -v (bersihkan volume) lalu up stack tangkap")
    compose("down", "-v", check=False, timeout=180)
    compose("up", "-d", *GEN_SVCS, check=True, timeout=300)
    wait_sensor()
    sess_meta = []
    for s in bd["sessions"]:
        sid = s["id"]
        ssplit = s.get("split", split)   # split per sesi (penting untuk batch E rantai)
        log(f"-- sesi {sid} mulai (split={ssplit}) --")
        st = time.time()
        threads = [threading.Thread(target=run_ip, args=(ip, spec, sid, ssplit))
                   for ip, spec in s["ip_roles"].items()]
        for t in threads: t.start()
        for t in threads: t.join()
        time.sleep(15)   # drain flow telat terbit
        en = time.time()
        sess_meta.append({"id": sid, "split": ssplit, "seed": s["seed"],
                          "kind": s.get("kind", "base"),
                          "t_start": round(st, 3), "t_end": round(en, 3),
                          "first_attack": s.get("first_attack"),
                          "attackers": s.get("attackers"), "benigns": s.get("benigns")})
        log(f"-- sesi {sid} selesai ({en-st:.0f}s) --")
        time.sleep(20)   # jeda antar sesi
    log("drain akhir 20s"); time.sleep(20)
    n = export_flows(batch)
    # tulis ground truth + metadata (gabung bila sudah ada dari batch lain)
    gt_path = OUT / "ground_truth.jsonl"
    with open(gt_path, "a") as f:
        for g in GT: f.write(json.dumps(g) + "\n")
    sm_path = OUT / "sessions.jsonl"
    with open(sm_path, "a") as f:
        for m in sess_meta: f.write(json.dumps(m) + "\n")
    log(f"ground truth +{len(GT)} rec -> {gt_path.name}; sesi +{len(sess_meta)} -> {sm_path.name}")
    log("down (matikan stack tangkap)")
    compose("down", check=False, timeout=180)
    log(f"=== BATCH {batch} SELESAI: {n} flow, {len(GT)} aktivitas, {len(sess_meta)} sesi ===")

if __name__ == "__main__":
    main()
