"""Lapisan 2: baca eve.json secara kontinu, normalkan, lalu kirim ke Redis Stream."""
import json, os, time
import redis
from features import Extractor

r, ex = redis.Redis("redis"), Extractor()
path = "/eve/eve.json"
while not os.path.exists(path): time.sleep(.2)
f = open(path); f.seek(0, 2)
buf = ""
while True:
    line = f.readline()
    if not line:
        if os.path.getsize(path) < f.tell(): f.seek(0)
        time.sleep(.05); continue
    buf += line
    if not buf.endswith("\n"): continue
    e, buf = json.loads(buf), ""
    if e.get("event_type") != "flow" or e["src_ip"] == "172.30.0.10" or ":" in e["src_ip"]: continue
    r.xadd("flows", {"d": json.dumps({"raw": e, "x": ex(e), "t_ingest": time.time()})}, maxlen=50000, approximate=True)
