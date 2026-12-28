#!/usr/bin/env python3
"""Uji asap plumbing tangkap run2: stack naik, generator jalan di IP masing-masing,
Suricata mencatat flow. Tidak menulis ground truth final."""
import json, subprocess, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
CF = ["-f", "compose.yml", "-f", "compose.run2.yml"]
def comp(*a, **k): return subprocess.run(["docker","compose"]+CF+list(a), cwd=str(ROOT), text=True, **k)
def log(*a): print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)

log("down -v"); comp("down","-v", timeout=180)
log("up target sensor g1 g2"); comp("up","-d","target","sensor","g1","g2", check=True, timeout=300)
for i in range(30):
    r = comp("exec","-T","sensor","sh","-c","test -f /eve/eve.json && pgrep suricata>/dev/null && echo ok",
             capture_output=True, timeout=30)
    if "ok" in (r.stdout or ""): log(f"sensor siap {i*3}s"); break
    time.sleep(3)
time.sleep(5)
log("benign 20s di g1 + portscan di g2 (paralel)")
p1 = comp("exec","-T","-e","DUR=20", "g1","python3","/lab/r2_benign.py", capture_output=True)
log("g1:", (p1.stdout or p1.stderr or "").strip()[-120:])
p2 = comp("exec","-T","-e","PORTS=1-400","-e","TIMING=T4","g2","sh","/lab/r2_portscan.sh", capture_output=True)
log("g2:", (p2.stdout or p2.stderr or "").strip()[-120:])
time.sleep(12)
log("ekspor & hitung src_ip flow")
r = comp("exec","-T","sensor","sh","-c","grep -F '\"event_type\":\"flow\"' /eve/eve.json || true",
         capture_output=True, timeout=120)
flows=[json.loads(l) for l in (r.stdout or "").splitlines() if l.strip()]
from collections import Counter
c=Counter(f["src_ip"] for f in flows if ":" not in f["src_ip"])
log("total flow:",len(flows))
log("src_ip (IPv4) teratas:", dict(c.most_common(8)))
log("down"); comp("down", timeout=180)
log("SMOKE SELESAI")
