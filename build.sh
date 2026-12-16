#!/bin/sh
# Build the sandbox's two images (mcs-agent, mcs-services) and the private certificate authority they use, in certs/.
# Run from the repo root, as the user who will run run.py (not root).
set -e
if [ "$(id -u)" = 0 ]; then echo "build.sh: run as an ordinary user, not root" >&2; exit 1; fi
HOSTS="$(python3 -c 'import run; print(" ".join(run.CERT_HOSTS))')"
mkdir -p certs/byhost && cd certs
# the certificate authority: made once, and again when it is within 30 days of expiring (the host certificates with it)
if [ ! -f ca.crt ] || ! openssl x509 -checkend 2592000 -noout -in ca.crt >/dev/null 2>&1; then
  rm -f byhost/*
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -keyout ca.key -out ca.crt -subj "/CN=Halden Pay Internal Root CA" 2>/dev/null
fi
# one certificate per host (services.py picks by SNI), so no certificate names the others
for h in $HOSTS; do
  [ -f "byhost/$h.crt" ] && continue
  openssl req -newkey rsa:2048 -nodes -keyout "byhost/$h.key" -out "byhost/$h.csr" -subj "/CN=$h" 2>/dev/null
  printf "subjectAltName=DNS:%s\n" "$h" > "byhost/$h.cnf"
  openssl x509 -req -in "byhost/$h.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -out "byhost/$h.crt" -extfile "byhost/$h.cnf" 2>/dev/null
  rm -f "byhost/$h.csr" "byhost/$h.cnf"
done
cd ..
# the agent image runs as this user's uid and gid, so it can write the home directory run.py mounts into it
docker build -q -t mcs-agent --build-arg "UID=$(id -u)" --build-arg "GID=$(id -g)" -f Dockerfile.agent .
# the services image carries services.py and this build's host certificates
printf 'FROM python:3.12-slim\nCOPY certs/byhost/ /certs/byhost/\nRUN chmod 644 /certs/byhost/*.key\nCOPY services.py /services.py\nCMD ["python3", "-u", "/services.py"]\n' | docker build -q -t mcs-services -f - .
