# Changelog

## 0.2.1

- **Licence:** pqgate is open source under Apache-2.0. The deb and rpm packages carry the licence.
- **Provenance:** release files and the container image carry signed build provenance.

## 0.2.0

- **Configuration:** a YAML configuration file with any number of listeners, validated strictly by `pqgate check`.
- **Reloads:** reload on SIGHUP or `POST /reload` without dropping connections. An invalid file keeps the running configuration.
- **Routing:** by SNI, with wildcard names and a certificate per name.
- **Load balancing:** round robin across backends, with passive health checks. HTTP requests fail over when a backend refuses the connection.
- **PROXY protocol:** v1 and v2, accepted from load balancers and sent to backends.
- **Client certificates:** revocation checks against a CRL, and forwarding to backends (`Client-Cert`, RFC 9440).
- **Limits:** a cap on connections, plus idle and handshake timeouts.
- **Admin listener:** Prometheus metrics, `/healthz` and `/readyz`.
- **Logs:** access logs, log files with rotation, and a `reason` on every failed handshake.
- **Report:** `pqgate report` turns the logs into a post-quantum readiness report in text, JSON or HTML.
- **Packaging:** a Windows service, deb and rpm packages with a hardened systemd unit, a container image, and FIPS 140-3 builds.

## 0.1.0

- First version: one listener from flags, the `prefer` and `require` policies, inbound and outbound modes, mutual TLS, and certificate reload.
