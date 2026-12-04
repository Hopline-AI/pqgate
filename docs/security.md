# Security

## What pqgate protects

pqgate protects TLS key exchange against "record now, decrypt later" attacks. Traffic captured today could be decrypted once a large quantum computer exists. A hybrid key exchange such as X25519MLKEM768 stays secure while either half holds: the classical X25519 or the post-quantum ML-KEM. So it is no weaker than what it replaces.

Under both policies pqgate refuses:
- TLS 1.0 and 1.1 (RFC 8996);
- RSA key transport, which has no forward secrecy;
- CBC suites;
- any backend certificate that doesn't verify. There is no option to skip verification.

## What it does not protect

- **Authentication is still classical.** Certificates are ECDSA or RSA because public CAs don't issue ML-DSA certificates yet. An attacker with a quantum computer in the future could impersonate a server or client. They could not decrypt traffic recorded today.
- **The leg between pqgate and a plain backend is unencrypted.** Run pqgate on the same host as the backend, or on a network you trust. Otherwise use `https://` or `tls://` so that leg is post-quantum too.
- **Classical clients under `prefer` get classical key exchange.** `prefer` exists for migration. Use the report to find those clients, then switch to `require`.
- **There is no CNSA 2.0 mode.** Go doesn't let a server limit TLS 1.3 to AES-256, which CNSA 2.0 requires.
- **Revocation checks cover the client's own certificate only, from a local CRL file.** pqgate does no OCSP and does not check intermediates.

## Trust boundaries

- **Spoofed headers.** pqgate removes `Client-Cert`, `Client-Cert-Chain` and `X-Client-Cert-Subject` from every client request, and replaces `X-Forwarded-For`, `-Host` and `-Proto`. A backend can trust these headers only if pqgate is the sole way to reach it.
- **PROXY protocol.** With `proxy_protocol: true`, pqgate requires the header and believes the address in it. Only enable it when a load balancer you control is the sole thing that can reach the port.
- **The admin listener.** It has no authentication and can trigger reloads. Bind it to localhost or a management network.

## Hardening

- **The deb and rpm packages.** They run pqgate as an unprivileged `pqgate` user under a restrictive systemd unit, with only `CAP_NET_BIND_SERVICE`. Keep private keys readable by root and the `pqgate` group only. `/etc/pqgate` ships as `root:pqgate 0750`.
- **FIPS 140-3.** The FIPS builds (`pqgate-fips-*`) use the Go Cryptographic Module v1.0.0 and start in FIPS 140-3 mode. In that mode, plain X25519 is not an approved fallback, so `prefer` falls back only to P-256 or P-384. Check the module's current CMVP status yourself if your compliance programme depends on it.
- **Dependencies.** Two Go modules, both listed in `go.mod`. Each binary records them in its build information (`go version -m pqgate`).

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
