# pqgate

pqgate adds post-quantum TLS to software that can't be upgraded. Run it in front of an old service to accept post-quantum connections, or next to an old client so its outgoing calls use post-quantum key exchange.

Public websites behind a CDN usually have post-quantum key exchange already. The gaps are internal services, partner links, and apps on old Java, .NET or OpenSSL builds. pqgate covers those without changing the app.

It is one static binary built on Go's standard library, with no dependencies.

## Install

```
git clone https://github.com/Hopline-AI/pqgate && cd pqgate && go build .
```

Building it needs Go 1.27 or later. The binary runs on Linux, Windows and macOS.

## Use

Accept post-quantum TLS in front of a legacy web app:

```
pqgate -listen :443 -cert app.pem -key app.key -to http://127.0.0.1:8080
```

Do the same for any protocol that runs over TLS, such as LDAPS, a message queue, or a custom TCP service. pqgate passes the bytes through unchanged:

```
pqgate -listen :636 -cert ldap.pem -key ldap.key -to tcp://10.0.4.12:389
```

Make an old client's outgoing calls post-quantum. Point the client at `http://127.0.0.1:9000` instead of the partner, and pqgate makes the TLS connection to the partner:

```
pqgate -listen 127.0.0.1:9000 -to https://api.partner.example -policy require
```

For partners that require mutual TLS, pass your client certificate with `-to-cert` and `-to-key`. To require client certificates on your own listener, use `-client-ca`. A backend with a private CA or a self-signed certificate takes `-to-ca`. There is no option to skip verification.

`-to` takes four schemes. `http://` and `https://` go through a reverse proxy, which sets `X-Forwarded-For` and `X-Forwarded-Proto` and serves HTTP/2 to clients. `tcp://` and `tls://` pass bytes through unchanged. An `s` in the scheme means pqgate opens TLS to the backend.

The `Host` header works like this:
- When pqgate terminates TLS for clients, it passes on the client's `Host`.
- When the listener is plain, as in the outbound case, pqgate sends the backend's own host name.

## Policies

`-policy prefer` is the default. It offers X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 and MLKEM1024 first. Clients that support none of them fall back to classical ECDHE, and pqgate logs those connections as `"pq":false`.

`-policy require` accepts only TLS 1.3 with one of those four key exchanges. pqgate refuses every other client, and every other backend, and logs the reason.

Both policies always refuse:
- TLS 1.0 and 1.1;
- RSA key transport (`TLS_RSA_*`), even with an RSA certificate;
- CBC cipher suites.

To roll out, run `prefer` and read the logs to see which clients and partners would break. Switch to `require` once none would.

## Logs

pqgate writes one JSON line to stderr for each TLS handshake, on either side:

```
{"time":"…","level":"INFO","msg":"tls","side":"client","addr":"10.0.8.31:51702","version":"TLS 1.3","group":"X25519MLKEM768","pq":true,"cipher":"TLS_AES_128_GCM_SHA256","sni":"loans.bank.internal"}
{"time":"…","level":"WARN","msg":"handshake failed","side":"client","addr":"10.0.8.40:50110","err":"tls: no key exchanges supported by both client and server"}
{"time":"…","level":"INFO","msg":"tls","side":"backend","addr":"api.partner.example:443","version":"TLS 1.3","group":"X25519MLKEM768","pq":true,"cipher":"TLS_AES_128_GCM_SHA256"}
```

`client_cert` records the subject of a client certificate, if one was presented. A plain TCP connect that closes without a ClientHello, such as a load balancer's health check, is not logged. To count how many handshakes were post-quantum:

```
jq -r 'select(.msg == "tls") | "\(.side) pq=\(.pq)"' pqgate.log | sort | uniq -c
```

## Running it

- **Certificate renewal:** pqgate reloads certificates when their files change. It doesn't need a restart, and a broken half-written file keeps the last good certificate in service.
- **Shutdown:** on SIGTERM or Ctrl-C, pqgate stops accepting connections and waits for open ones. The wait lasts up to `-drain`, 30 seconds by default.
- **Timeouts:** handshakes time out after 10 seconds. HTTP request headers also have 10 seconds.
- **FIPS 140-3 mode:** pqgate runs under `GODEBUG=fips140=on`. The post-quantum key exchanges still work, but plain X25519 is not approved there, so `prefer` falls back only to P-256 or P-384.

## Limits

- **Certificates are still classical, ECDSA or RSA.** Public CAs don't issue ML-DSA certificates yet, so pqgate protects key exchange against recorded-now, decrypted-later attacks but not authentication.
- **No CNSA 2.0 AES-256-only mode.** Go doesn't let a server choose its TLS 1.3 cipher suites, and CNSA 2.0 requires AES-256.
- **HTTP/1.1 only to backends.** Clients get HTTP/2.
- **No PROXY protocol.** In `tcp://` mode the backend sees pqgate's address, not the client's.

## How it was checked

The test suite covers both policies against each class of client: post-quantum, classical, TLS 1.2, RSA key transport and CBC. It also covers both directions, mutual TLS, half-closed TCP streams, HTTP/2 and certificate reloading.

In a run outside the test suite:
- [pqready](https://github.com/Hopline-AI/pqready) found no key-exchange or protocol findings on pqgate, including with an RSA certificate.
- OpenSSL 4.1 negotiated all four post-quantum key exchanges. `require` refused its X25519-only, TLS 1.2, TLS 1.1, `TLS_RSA` and CBC attempts.
- 200 MB downloads came through intact over the reverse proxy and over TCP pass-through.
- An in-flight transfer finished after SIGTERM.
- The curl that ships with macOS (LibreSSL 3.3.6) has no post-quantum support. `prefer` served it and logged it as `"pq":false`, and `require` refused it.
