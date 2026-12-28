"""Hasilkan rencana sesi run2 yang reproducible (seed tercatat).

Rancangan:
- Kolam 6 IP generator (172.30.2.11..16), satu IP per kontainer g1..g6.
- Sesi DASAR (batch A train, B val, C test): 3 IP benign + 3 IP penyerang, benign berjalan
  BERSAMAAN dengan serangan. "Serangan pertama" dirotasi deterministik (port_scan,
  brute_force, http_flood) termasuk http_flood tanpa riwayat. Sebagian IP penyerang
  MELANJUTKAN benign setelah serangannya (uji benign-sesudah-serangan IP sama).
  Di TEST, pendahulu benign-lanjutan dikendalikan agar memuat sesudah port_scan,
  brute_force, DAN http_flood (bukan hanya flood).
- Sesi BERANTAI (batch E): tiap IP penyerang menjalankan RANTAI serangan dalam IP yang
  SAMA (benign->scan, scan->flood, scan->brute, flood->scan, brute->flood, sebagian
  diakhiri benign). Ini menguji langsung bug run1 (riwayat scan memengaruhi kelas flood)
  dan mencegah model belajar "serangan = riwayat kosong". 3 latih + 1 validasi + 1 uji.
- Evasion (batch D): IP bersih, slow scan + slow brute, tidak ada di data latih.
- Pembagian PER SESI. Parameter divariasikan per seed.

Keluaran: results/run2/plan.json
"""
import json, random, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "results" / "run2"
OUT.mkdir(parents=True, exist_ok=True)
MASTER = 20261228
IPS = [f"172.30.2.{i}" for i in range(11, 17)]
ATTACKS = ["port_scan", "brute_force", "http_flood"]

def benign_params(rng, dur):
    return {"DUR": str(dur),
            "RMIN": f"{rng.choice([0.3,0.4,0.5,0.6]):.2f}",
            "RMAX": f"{rng.choice([1.0,1.2,1.5,1.8]):.2f}",
            "HTTP_PROB": f"{rng.choice([0.6,0.7,0.75,0.85]):.2f}",
            "FILES": rng.choice(["f1,f8,f64,f512", "f8,f64,f512,f2048", "f1,f8,f64"])}

def attack_params(rng, kind, light=False):
    if kind == "port_scan":
        return {"PORTS": rng.choice(["1-1024","1-2048","1-1500","20-1800","1-900"]),
                "TIMING": rng.choice(["T3","T4"])}
    if kind == "brute_force":
        accts = ["labuser","admin","root","test","oracle","postgres","ubuntu","guest"]
        k = rng.choice([3,4] if light else [3,4,5])
        return {"ACCOUNTS": " ".join(rng.sample(accts, k)), "THREADS": str(rng.choice([8,12,16]))}
    if kind == "http_flood":
        return {"DUR": str(rng.choice([12,14,16] if light else [14,18,20,24])),
                "PAR": str(rng.choice([6,8] if light else [6,8,12,16])),
                "FILE": rng.choice(["f8.bin","f64.bin"])}
    return {}

def act_attack(rng, kind, light=False):
    return {"gen": kind, "params": attack_params(rng, kind, light)}

def act_benign(rng, dur, after=None):
    a = {"gen": "benign", "params": benign_params(rng, dur)}
    if after:
        a["note"] = "benign_sesudah_serangan_IP_sama"; a["after"] = after
    return a

def make_session(idx, sid, split, first_attack, cont_after=None):
    seed = MASTER * 100 + idx
    rng = random.Random(seed)
    pool = IPS[:]; rng.shuffle(pool)
    attackers, benigns = pool[:3], pool[3:]
    rest = [a for a in ATTACKS if a != first_attack]; rng.shuffle(rest)
    kinds = [first_attack] + rest
    delays = {attackers[0]: 2}
    d2 = sorted(rng.sample([8,12,16,20,25,30], 2))
    delays[attackers[1]], delays[attackers[2]] = d2[0], d2[1]
    sess_dur = 210
    ips = {}
    for ip in benigns:
        ips[ip] = {"role": "benign", "delay": rng.choice([0,1,2]),
                   "activities": [act_benign(rng, sess_dur)]}
    # IP mana yang lanjut benign: yang jenis serangannya == cont_after (bila ditentukan)
    cont_ip = None
    if cont_after:
        cont_ip = next(ip for ip, k in zip(attackers, kinds) if k == cont_after)
    else:
        cont_ip = rng.choice(attackers)
    for ip, kind in zip(attackers, kinds):
        acts = [act_attack(rng, kind)]
        if ip == cont_ip:
            acts.append(act_benign(rng, rng.choice([80,100,120]), after=kind))
        ips[ip] = {"role": "attacker", "attack": kind, "cont_benign": ip == cont_ip,
                   "delay": delays[ip], "activities": acts}
    return {"id": sid, "split": split, "seed": seed, "kind": "base", "first_attack": first_attack,
            "cont_after": cont_after, "attackers": attackers, "benigns": benigns, "ip_roles": ips}

def make_chain_session(idx, sid, split):
    """Rantai serangan dalam IP yang sama, menguji pengaruh riwayat lintas jenis."""
    seed = MASTER * 100 + idx
    rng = random.Random(seed)
    pool = IPS[:]; rng.shuffle(pool)
    # 5 rantai inti (semua transisi yang diminta tinjauan) + 1 IP benign murni
    chains = [
        ("benign", "port_scan"),          # benign -> serangan
        ("port_scan", "http_flood"),       # scan -> flood (bug utama run1)
        ("port_scan", "brute_force"),      # scan -> brute
        ("http_flood", "port_scan"),       # flood -> scan
        ("brute_force", "http_flood"),     # brute -> flood
    ]
    # dua rantai (acak ber-seed di antara yang berakhir serangan) ditutup benign
    end_benign_idx = set(rng.sample([1, 2, 3, 4], 2))
    ips = {}
    attackers = pool[:5]; benign_ip = pool[5]
    for n, (ip, chain) in enumerate(zip(attackers, chains)):
        acts, prev_atk = [], None
        for j, step in enumerate(chain):
            if step == "benign":
                acts.append(act_benign(rng, rng.choice([40,50,60]), after=prev_atk))
            else:
                acts.append(act_attack(rng, step, light=True)); prev_atk = step
        if n in end_benign_idx:
            acts.append(act_benign(rng, rng.choice([60,80]), after=prev_atk))
        ips[ip] = {"role": "attacker", "chain": list(chain), "end_benign": n in end_benign_idx,
                   "delay": rng.choice([2,4,6,8]), "activities": acts}
    ips[benign_ip] = {"role": "benign", "delay": rng.choice([0,1,2]),
                      "activities": [act_benign(rng, 240)]}
    return {"id": sid, "split": split, "seed": seed, "kind": "chain",
            "attackers": attackers, "benigns": [benign_ip], "ip_roles": ips}

def main():
    plan = {"master_seed": MASTER, "ip_pool": IPS, "attacks": ATTACKS, "batches": {}}
    base_layout = [("A","train","train",6), ("B","val","val",2), ("C","test","test",3)]
    gidx = 0
    for batch, prefix, split, n in base_layout:
        sessions = []
        for j in range(n):
            sid = f"{prefix}{j+1:02d}"
            first = ATTACKS[gidx % 3]
            # TEST: kendalikan pendahulu benign-lanjutan agar memuat ketiga jenis
            cont = ATTACKS[j % 3] if split == "test" else None
            sessions.append(make_session(gidx, sid, split, first, cont_after=cont))
            gidx += 1
        plan["batches"][batch] = {"split": split, "kind": "base", "sessions": sessions}

    # batch D evasion
    rng = random.Random(MASTER * 100 + 900)
    pool = IPS[:]; rng.shuffle(pool)
    ss_ip, sb_ip, ben_ips = pool[0], pool[1], pool[2:5]
    ips = {ss_ip: {"role":"attacker","attack":"slow_scan","delay":2,
                   "activities":[{"gen":"slow_scan","params":{"PORTS":"1-220","DELAY":"1200ms"}}]},
           sb_ip: {"role":"attacker","attack":"slow_brute","delay":5,
                   "activities":[{"gen":"slow_brute","params":{"N":"70","WAIT":"2.5"}}]}}
    for ip in ben_ips:
        ips[ip] = {"role":"benign","delay":rng.choice([0,1,2]),"activities":[act_benign(rng,260)]}
    plan["batches"]["D"] = {"split": "evasion", "kind": "evasion",
        "sessions": [{"id":"evas01","split":"evasion","seed":MASTER*100+900,"kind":"evasion",
                      "attackers":[ss_ip,sb_ip],"benigns":ben_ips,"ip_roles":ips}]}

    # batch E rantai: 3 train + 1 val + 1 test
    chain_layout = [("ctrain01","train"),("ctrain02","train"),("ctrain03","train"),
                    ("cval01","val"),("ctest01","test")]
    esess = []
    for sid, split in chain_layout:
        esess.append(make_chain_session(gidx, sid, split)); gidx += 1
    plan["batches"]["E"] = {"split": "mixed", "kind": "chain", "sessions": esess}

    (OUT / "plan.json").write_text(json.dumps(plan, indent=2))
    for b, bd in plan["batches"].items():
        print(f"batch {b} ({bd['kind']}):")
        for s in bd["sessions"]:
            if s["kind"] == "base":
                conts = [(ip, r["attack"]) for ip, r in s["ip_roles"].items() if r.get("cont_benign")]
                print(f"  {s['id']} split={s['split']} seed={s['seed']} pertama={s.get('first_attack')} "
                      f"lanjut_benign_sesudah={[c[1] for c in conts]}")
            elif s["kind"] == "chain":
                ch = [(''.join(w[0] for w in r['chain']) if 'chain' in r else 'B') for r in s["ip_roles"].values()]
                print(f"  {s['id']} split={s['split']} seed={s['seed']} rantai={[r.get('chain') for r in s['ip_roles'].values() if r.get('chain')]}")
            else:
                print(f"  {s['id']} split={s['split']} seed={s['seed']} evasion")
    print("plan ->", OUT / "plan.json")

if __name__ == "__main__":
    main()
