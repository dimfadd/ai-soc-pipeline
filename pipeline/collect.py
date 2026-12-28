"""Kolektor data latih berlabel dari lab.

Dipakai pada fase pengumpulan, sebelum model langsung dilatih. Membaca Redis Stream
"flows" yang sama dengan jalur produksi, lalu menuliskan vektor fitur beserta label
yang sedang aktif. Label diatur oleh skrip penjalan lewat kunci Redis "collect_label"
tepat sebelum tiap jenis lalu lintas dijalankan, sehingga penandaan mengikuti waktu
dan tidak ada tebakan. Flow yang muncul saat label kosong diabaikan.
"""
import json, os
import redis

r = redis.Redis("redis", decode_responses=True)
out = open("/state/collect.jsonl", "a", buffering=1)
last, n = "$", 0
print("kolektor siap", flush=True)
while True:
    for _, msgs in r.xread({"flows": last}, count=200, block=500) or []:
        for mid, m in msgs:
            last = mid
            label = r.get("collect_label") or ""
            if not label:
                continue
            d = json.loads(m["d"])
            out.write(json.dumps({"label": label, "x": d["x"], "src": d["raw"]["src_ip"]}) + "\n")
            n += 1
            if n % 50 == 0:
                print(f"terkumpul {n} flow (label terakhir: {label})", flush=True)
