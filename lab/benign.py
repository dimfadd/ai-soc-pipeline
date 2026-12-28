"""Lalu lintas normal: unduhan HTTP dan login SSH yang sah, berkecepatan wajar.

Login SSH memakai kata sandi akun uji dari lingkungan (LAB_SSH_PASSWORD), bukan dari
berkas. Ini menjadi dasar (baseline) untuk mengukur positif palsu.
"""
import os, random, time, urllib.request
import paramiko

TARGET = "172.30.0.10"
FILES = ["f1.bin", "f8.bin", "f64.bin", "f512.bin"]
pw = os.environ["LAB_SSH_PASSWORD"]
dur = int(os.getenv("DUR", "120"))
end = time.time() + dur
n_http = n_ssh = 0

while time.time() < end:
    if random.random() < 0.8:
        try:
            urllib.request.urlopen(f"http://{TARGET}/{random.choice(FILES)}", timeout=5).read()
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
    time.sleep(random.uniform(0.4, 1.2))

print(f"baseline selesai: {n_http} unduhan HTTP, {n_ssh} sesi SSH", flush=True)
