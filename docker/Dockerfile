FROM python:3.12-slim-trixie AS app
RUN pip install --no-cache-dir fastapi==0.115.* uvicorn==0.34.* redis==5.* httpx==0.28.* numpy==2.2.* xgboost-cpu==2.1.* \
 && apt-get update && apt-get install -y --no-install-recommends iptables && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONPATH=/app
CMD ["python"]

FROM debian:trixie-slim AS sensor
RUN apt-get update && apt-get install -y --no-install-recommends suricata && rm -rf /var/lib/apt/lists/*

FROM debian:trixie-slim AS target
RUN apt-get update && apt-get install -y --no-install-recommends nginx-light openssh-server && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd && useradd -m -s /bin/bash labuser \
 && for s in 1 8 64 512 2048; do head -c ${s}k /dev/urandom > /var/www/html/f$s.bin; done
COPY docker/target.sh /target.sh
CMD ["bash","/target.sh"]

FROM debian:trixie-slim AS traffic
RUN apt-get update && apt-get install -y --no-install-recommends nmap hydra python3 python3-paramiko curl && rm -rf /var/lib/apt/lists/*
COPY lab /lab
CMD ["sleep","infinity"]
