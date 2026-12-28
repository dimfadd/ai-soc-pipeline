"""Lalu lintas normal berparameter untuk run2.

Dijalankan di dalam kontainer generator yang punya satu IP lab sendiri, sehingga
seluruh flow yang dihasilkan bersumber dari IP itu (tidak perlu binding per-tool).
Campuran unduhan HTTP sah dan login SSH sah berkecepatan wajar sebagai dasar FPR.

Env:
  DUR       durasi detik (default 150)
  RMIN,RMAX jeda antar-permintaan detik (default 0.4..1.2) -> mengatur laju benign
  HTTP_PROB peluang request HTTP vs SSH (default 0.8)
  FILES     daftar berkas dipisah koma (default f1,f8,f64,f512)
"""
import os, random, time, urllib.request
import paramiko

TARGET = "172.30.0.10"
pw = os.environ["LAB_SSH_PASSWORD"]
dur = float(os.getenv("DUR", "150"))
rmin = float(os.getenv("RMIN", "0.4"))
rmax = float(os.getenv("RMAX", "1.2"))
http_prob = float(os.getenv("HTTP_PROB", "0.8"))
files = [f"{x}.bin" for x in os.getenv("FILES", "f1,f8,f64,f512").split(",")]
end = time.time() + dur
n_http = n_ssh = 0

while time.time() < end:
    if random.random() < http_prob:
        try:
            urllib.request.urlopen(f"http://{TARGET}/{random.choice(files)}", timeout=5).read()
            n_http += 1
        except Exception:
            pass
    else:
        try:
            c = paramiko.SSHClient()
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            c.connect(TARGET, username="labuser", password=pw, timeout=5,
                      allow_agent=False, look_for_keys=False)
            c.exec_command("uptime")
            c.close()
            n_ssh += 1
        except Exception:
            pass
    time.sleep(random.uniform(rmin, rmax))

print(f"benign selesai: {n_http} HTTP, {n_ssh} SSH", flush=True)
