#!/bin/sh
# Impor alert tersimpan ke Elasticsearch dengan mapping yang benar, lalu buat
# data view bisa menyusul di Kibana. Dijalankan dari host, mengirim lewat exec.
cd "$(dirname "$0")/.."
ES="docker compose exec -T elasticsearch curl -s"

echo "== buat indeks dengan mapping"
$ES -XDELETE localhost:9200/aisoc-alerts >/dev/null 2>&1
$ES -XPUT localhost:9200/aisoc-alerts -H 'content-type:application/json' --data-binary @- >/dev/null <<'JSON'
{"mappings":{"properties":{
  "@timestamp":{"type":"date"},
  "alert_id":{"type":"keyword"},
  "src_pseudo":{"type":"keyword"},
  "dest_port":{"type":"integer"},
  "proto":{"type":"keyword"},
  "app_proto":{"type":"keyword"},
  "threat_score":{"type":"float"},
  "classification":{"type":"keyword"},
  "model_version":{"type":"keyword"},
  "alerts_60s":{"type":"integer"},
  "inference_ms":{"type":"float"},
  "pipeline_ms":{"type":"float"},
  "mitre":{"properties":{"tactic":{"type":"keyword"},"tactic_id":{"type":"keyword"},"technique":{"type":"keyword"},"technique_id":{"type":"keyword"}}},
  "response":{"properties":{"action":{"type":"keyword"},"mode":{"type":"keyword"}}}
}}}
JSON

echo "== susun bulk dan kirim"
python3 - <<'PY'
import json
n=0
with open("results/alerts.jsonl") as f, open("/tmp/bulk.ndjson","w") as o:
    for l in f:
        if not l.strip(): continue
        d=json.loads(l)
        o.write(json.dumps({"index":{"_index":"aisoc-alerts","_id":d["alert_id"]}})+"\n")
        o.write(json.dumps(d)+"\n")
        n+=1
print("baris alert disusun:", n)
PY
docker compose exec -T elasticsearch curl -s -XPOST 'localhost:9200/_bulk' \
  -H 'content-type:application/x-ndjson' --data-binary @- < /tmp/bulk.ndjson \
  | python3 -c "import sys,json;d=json.load(sys.stdin);print('errors:',d['errors'],'items:',len(d['items']))"

echo "== jumlah dokumen terindeks:"
$ES 'localhost:9200/aisoc-alerts/_count'
echo
echo "== agregasi per klasifikasi dan teknik MITRE:"
$ES -XPOST 'localhost:9200/aisoc-alerts/_search' -H 'content-type:application/json' --data-binary @- <<'JSON' | python3 -c "import sys,json;d=json.load(sys.stdin);print([(b['key'],b['doc_count']) for b in d['aggregations']['per_cls']['buckets']])"
{"size":0,"aggs":{"per_cls":{"terms":{"field":"classification"}}}}
JSON