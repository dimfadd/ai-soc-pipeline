"""Penegak firewall di namespace jaringan target.

Satu-satunya komponen yang mengubah firewall. Membaca perintah dari berkas antrean
bersama (/state/fw_queue.jsonl) yang ditulis SOAR, karena namespace target terisolasi
dan tidak melihat Redis. Alamat divalidasi sebagai IPv4 dan ditolak bila masuk
whitelist. Setiap tindakan dicatat ke /state/enforcer.jsonl beserta waktunya,
sehingga MTTR dapat dihitung.
"""
import ipaddress, json, os, subprocess, time

P = json.load(open("/app/soar/policy.json"))
WL = [ipaddress.ip_network(w) for w in P["whitelist"]]
Q = "/state/fw_queue.jsonl"
log = open("/state/enforcer.jsonl", "a", buffering=1)
active = set()


def audit(**k):
    log.write(json.dumps({"t": time.time(), **k}) + "\n")


def valid(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and not any(a in w for w in WL)


def apply(op, ip):
    flag = "-I" if op == "block" else "-D"
    res = subprocess.run(["iptables", flag, "INPUT", "-s", ip, "-j", "DROP"],
                         capture_output=True, text=True)
    return res.returncode, res.stderr.strip()


def handle(c):
    ip, op = c.get("ip", ""), c.get("op")
    if op not in ("block", "unblock") or not valid(ip):
        audit(event="rejected", ip=ip, op=op)
        return
    if op == "block" and ip in active:
        return
    if op == "unblock" and ip not in active:
        return
    rc, err = apply(op, ip)
    if rc == 0:
        active.add(ip) if op == "block" else active.discard(ip)
    audit(event=op, ip=ip, alert_id=c.get("alert_id"), rc=rc, err=err,
          latency_s=round(time.time() - c.get("t_req", time.time()), 3))
    print(f"{op} {ip} rc={rc}", flush=True)


# Mulai dari akhir berkas supaya hanya perintah baru yang ditindak.
while not os.path.exists(Q):
    time.sleep(0.2)
f = open(Q)
f.seek(0, 2)
print("enforcer siap, memantau antrean berkas", flush=True)
while True:
    line = f.readline()
    if not line:
        time.sleep(0.2)
        continue
    try:
        handle(json.loads(line))
    except json.JSONDecodeError:
        pass
