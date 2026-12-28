"""Lapisan 5: playbook respons bertingkat dengan persetujuan analis dan rollback."""
import hmac, ipaddress, json, os, time
import redis
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

P = json.load(open("/app/soar/policy.json"))
WL = [ipaddress.ip_network(w) for w in P["whitelist"]]
r, app = redis.Redis("redis", decode_responses=True), FastAPI(title="SOAR")
log = open("/state/audit.jsonl", "a", buffering=1)
# Perintah firewall dikirim lewat berkas bersama, bukan Redis, karena enforcer
# berada di namespace jaringan target yang terisolasi dan tidak melihat Redis.
fwq = open("/state/fw_queue.jsonl", "a", buffering=1)

def fw_send(op, ip, alert_id):
    fwq.write(json.dumps({"op": op, "ip": ip, "alert_id": alert_id, "t_req": time.time()}) + "\n")

def auth(tok):
    if not hmac.compare_digest(tok or "", os.environ["SOAR_TOKEN"]): raise HTTPException(401)

def audit(**k):
    log.write(json.dumps({"t": time.time(), **k}) + "\n")

def request_block(ip, alert_id, by):
    if any(ipaddress.ip_address(ip) in w for w in WL): return "suppressed_whitelist"
    if os.getenv("SOAR_MODE") != "enforce": return "would_block"
    if r.get(f"blocked:{ip}"): return "already_blocked"
    if by == "auto":
        k = f"rate:{int(time.time() // 60)}"
        n = r.incr(k); r.expire(k, 120)
        if n > P["max_blocks_per_minute"]: return "escalate"
    r.set(f"blocked:{ip}", alert_id, ex=P["block_ttl_seconds"])
    fw_send("block", ip, alert_id)
    return "block"

class Hook(BaseModel):
    alert: dict
    ip: str

@app.post("/webhook")
def webhook(h: Hook, x_soar_token: str = Header(None)):
    auth(x_soar_token); a = h.alert
    if a["threat_score"] >= P["block_score"] and a["alerts_60s"] >= P["block_min_alerts_60s"]:
        act = request_block(h.ip, a["alert_id"], "auto")
    else: act = "escalate"
    if act == "escalate" and not r.set(f"pending_src:{h.ip}", a["alert_id"], ex=60, nx=True): act = "log"
    if act == "escalate":
        r.hset("pending", a["alert_id"], json.dumps({"ip": h.ip, "alert": a}))
    audit(event="decision", alert_id=a["alert_id"], src=a["src_pseudo"], cls=a["classification"],
          score=a["threat_score"], alerts_60s=a["alerts_60s"], action=act, by="playbook")
    return {"action": act, "mode": os.getenv("SOAR_MODE")}

@app.get("/pending")
def pending(x_soar_token: str = Header(None)):
    auth(x_soar_token)
    return [json.loads(v)["alert"] for v in r.hvals("pending")]

class Decision(BaseModel):
    approve: bool
    analyst: str

@app.post("/pending/{alert_id}")
def decide(alert_id: str, d: Decision, x_soar_token: str = Header(None)):
    auth(x_soar_token)
    v = r.hget("pending", alert_id)
    if not v: raise HTTPException(404)
    r.hdel("pending", alert_id); v = json.loads(v)
    act = request_block(v["ip"], alert_id, "analyst") if d.approve else "dismissed"
    audit(event="analyst_decision", alert_id=alert_id, src=v["alert"]["src_pseudo"], action=act, by=d.analyst)
    return {"action": act}

@app.post("/rollback/{alert_id}")
def rollback(alert_id: str, d: Decision, x_soar_token: str = Header(None)):
    auth(x_soar_token)
    for k in r.scan_iter("blocked:*"):
        if r.get(k) == alert_id:
            ip = k.split(":", 1)[1]; r.delete(k)
            fw_send("unblock", ip, alert_id)
            audit(event="rollback", alert_id=alert_id, action="unblock", by=d.analyst)
            return {"action": "unblock"}
    raise HTTPException(404)
