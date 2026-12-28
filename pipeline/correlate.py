"""Lapisan 4: bentuk alert berskema tetap, petakan ke MITRE ATT&CK, indeks, panggil SOAR.

Dua mode penilaian (env SCORE_BATCH):
  SCORE_BATCH=1 (default run2): seluruh pesan yang dibaca sekali xread dinilai dalam SATU
    panggilan /score_batch ke layanan inferensi. Ini memangkas round-trip per-flow yang
    menjadi penyebab utama penumpukan antrean saat banjir pada run1.
  SCORE_BATCH=0: perilaku lama, satu panggilan /score per flow (untuk pembanding "sebelum").

Latensi inferensi (durasi panggilan model) dan latensi pipa (ingest -> selesai dinilai)
dicatat terpisah di scored.jsonl.
"""
import hashlib, hmac, json, os, time, uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
import httpx, redis

MITRE = {"port_scan": ("TA0007", "Discovery", "T1046", "Network Service Discovery"),
         "brute_force": ("TA0006", "Credential Access", "T1110.001", "Password Guessing"),
         "http_flood": ("TA0040", "Impact", "T1499.002", "Service Exhaustion Flood")}
key = os.environ["PSEUDONYM_KEY"].encode()
def pseudo(ip): return "src-" + hmac.new(key, ip.encode(), hashlib.sha256).hexdigest()[:12]
def iso(t): return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="milliseconds")

BATCH = os.getenv("SCORE_BATCH", "1") != "0"
r, http, recent = redis.Redis("redis"), httpx.Client(timeout=15), defaultdict(deque)
ES, last, bulk, flushed = os.getenv("ES_URL", "http://elasticsearch:9200"), "$", [], time.time()
out = open("/state/scored.jsonl", "a", buffering=1)
alerts_out = open("/state/alerts.jsonl", "a", buffering=1)
print(f"correlator siap, SCORE_BATCH={BATCH}", flush=True)

def flush():
    global bulk, flushed
    if bulk:
        try: http.post(ES + "/_bulk", content="\n".join(bulk) + "\n", headers={"content-type": "application/x-ndjson"})
        except httpx.HTTPError: pass   # SIEM mati tidak boleh menghentikan deteksi
    bulk, flushed = [], time.time()

def handle(e, x, t_ingest, s, now, batch_ms, bsize):
    """Bangun dokumen alert/flow dari satu hasil skor, panggil SOAR bila alert."""
    global bulk
    ip = e["src_ip"]
    doc = {"@timestamp": iso(now), "alert_id": None, "src_pseudo": pseudo(ip), "dest_port": e.get("dest_port"),
           "proto": e["proto"], "app_proto": e.get("app_proto"), "threat_score": s["threat_score"],
           "classification": s["class"], "model_version": s["model"],
           "inference_ms": round(batch_ms / max(bsize, 1), 3), "batch_infer_ms": round(batch_ms, 3),
           "batch_size": bsize, "pipeline_ms": round((now - t_ingest) * 1e3, 2)}
    rec = {"t": now, "ip": ip, "flow_start": e["flow"]["start"], "flow_end": e["flow"]["end"],
           "t_eve": e["timestamp"], "score": s["threat_score"], "class": s["class"], "alert": s["is_alert"],
           "pipeline_ms": doc["pipeline_ms"], "inference_ms": doc["inference_ms"],
           "batch_infer_ms": round(batch_ms, 3), "batch_size": bsize}
    if s["is_alert"]:
        q = recent[ip]; q.append(now)
        while q[0] < now - 60: q.popleft()
        a, an, tq, tn = MITRE[s["class"]]
        doc.update(alert_id=uuid.uuid4().hex[:16], alerts_60s=len(q), top_features=s.get("top_features", []),
                   mitre={"tactic_id": a, "tactic": an, "technique_id": tq, "technique": tn})
        res = http.post("http://soar:8100/webhook", json={"alert": doc, "ip": ip},
                        headers={"x-soar-token": os.environ["SOAR_TOKEN"]}).json()
        doc["response"] = res
        rec["action"] = res["action"]
        alerts_out.write(json.dumps(doc) + "\n")
    bulk += [json.dumps({"index": {"_index": "aisoc-alerts" if s["is_alert"] else "aisoc-flows"}}), json.dumps(doc)]
    out.write(json.dumps(rec) + "\n")

while True:
    for _, msgs in r.xread({"flows": last}, count=200, block=200) or []:
        items = []
        for mid, m in msgs:
            last = mid; d = json.loads(m[b"d"]); items.append((d["raw"], d["x"], d["t_ingest"]))
        if not items:
            continue
        if BATCH:
            resp = http.post("http://inference:8000/score_batch",
                             json={"xs": [x for _, x, _ in items]}).json()
            scores, batch_ms, bsize = resp["results"], resp["batch_infer_ms"], resp["batch_size"]
            now = time.time()
            for (e, x, t_ing), s in zip(items, scores):
                handle(e, x, t_ing, s, now, batch_ms, bsize)
        else:
            for e, x, t_ing in items:
                s = http.post("http://inference:8000/score", json={"x": x}).json()
                now = time.time()
                handle(e, x, t_ing, s, now, float(s.get("latency_ms", 0.0)), 1)
    if bulk and (len(bulk) > 400 or time.time() - flushed > 1): flush()
