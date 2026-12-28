"""Rekayasa fitur. Dipakai bersama oleh pelatihan dan jalur langsung.

Alamat IP hanya dipakai sebagai kunci jendela waktu, tidak pernah menjadi fitur.
"""
from collections import defaultdict, deque
from datetime import datetime

FLOW = ["dur", "spkts", "dpkts", "sbytes", "dbytes", "smean", "dmean", "byte_ratio", "no_reply",
        "is_tcp", "is_udp", "svc_http", "svc_ssh", "svc_dns"]
STATS = ["flows", "ports", "same_port", "small_ratio", "ssh_flows"]
V1 = FLOW + [f"{s}_60s" for s in STATS]
V2 = V1 + [f"{s}_600s" for s in STATS]
SETS = {"v1": V1, "v2": V2}

def ts(s):
    return datetime.fromisoformat(s).timestamp()

def flow_features(e):
    f = e["flow"]
    sp, dp, sb, db = f["pkts_toserver"], f["pkts_toclient"], f["bytes_toserver"], f["bytes_toclient"]
    app = e.get("app_proto", "")
    return {"dur": max(0.0, ts(f["end"]) - ts(f["start"])), "spkts": sp, "dpkts": dp, "sbytes": sb, "dbytes": db,
            "smean": sb / max(sp, 1), "dmean": db / max(dp, 1), "byte_ratio": sb / max(sb + db, 1),
            "no_reply": float(dp == 0), "is_tcp": float(e["proto"] == "TCP"), "is_udp": float(e["proto"] == "UDP"),
            "svc_http": float(app == "http"), "svc_ssh": float(app == "ssh"), "svc_dns": float(app == "dns")}

class Extractor:
    """Jendela geser per sumber, 60 detik dan 600 detik."""
    def __init__(self):
        self.hist = defaultdict(deque)

    def __call__(self, e):
        x, t, port = flow_features(e), ts(e["timestamp"]), e.get("dest_port", 0)
        h = self.hist[e["src_ip"]]
        h.append((t, port, x["dpkts"] <= 1, x["svc_ssh"]))
        while h and h[0][0] < t - 600:
            h.popleft()
        for w in (60, 600):
            r = [q for q in h if q[0] >= t - w]
            n = len(r)
            x.update({f"flows_{w}s": n, f"ports_{w}s": len({q[1] for q in r}),
                      f"same_port_{w}s": sum(q[1] == port for q in r) / n,
                      f"small_ratio_{w}s": sum(q[2] for q in r) / n, f"ssh_flows_{w}s": sum(q[3] for q in r)})
        return x
