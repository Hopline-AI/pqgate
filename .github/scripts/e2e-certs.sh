#!/usr/bin/env bash
# Makes a throwaway CA (ca.pem) and a server certificate for localhost and
# 127.0.0.1 (server.pem, server.key) in directory $1.
set -euo pipefail
mkdir -p "$1"
cd "$1"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
	-subj /CN=pqgate-e2e-ca -keyout ca.key -out ca.pem
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
	-subj /CN=localhost -keyout server.key -out server.csr
printf '%s\n' basicConstraints=critical,CA:FALSE extendedKeyUsage=serverAuth \
	subjectAltName=DNS:localhost,IP:127.0.0.1 >server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 \
	-extfile server.ext -out server.pem
openssl verify -CAfile ca.pem server.pem
