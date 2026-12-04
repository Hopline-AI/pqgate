# Configuration

pqgate reads one YAML file, given with `pqgate run -config FILE`. Unknown keys are errors, so a typo fails `pqgate check` instead of being ignored.

The example below covers the common cases:
- the first listener handles two internal applications on one port;
- the second listener protects a TCP service;
- the third makes post-quantum calls to a partner on behalf of an old client.

```yaml
admin:
  listen: 127.0.0.1:9090

log:
  file: /var/log/pqgate/pqgate.log
  access: true

listeners:
  - name: apps
    listen: ":443"
    policy: prefer
    proxy_protocol: true
    tls:
      certificates:
        - {cert: /etc/pqgate/loans.pem, key: /etc/pqgate/loans.key}
        - {cert: /etc/pqgate/wildcard.pem, key: /etc/pqgate/wildcard.key}
      client_ca: /etc/pqgate/branch-ca.pem
      client_crl: /etc/pqgate/branch-ca.crl
    routes:
      - sni: [loans.bank.internal]
        to: ["http://10.0.1.5:8080", "http://10.0.1.6:8080"]
        forward_client_cert: true
      - sni: ["*.apps.bank.internal"]
        to: ["https://10.0.2.9:8443"]
        backend_tls: {ca: /etc/pqgate/internal-ca.pem}

  - name: ldaps
    listen: ":636"
    policy: require
    idle_timeout: 30m
    tls:
      certificates: [{cert: /etc/pqgate/ldap.pem, key: /etc/pqgate/ldap.key}]
    routes:
      - to: ["tcp://10.0.4.12:389"]

  - name: partner-api
    listen: 127.0.0.1:9000
    policy: require
    routes:
      - to: ["https://api.partner.example"]
        backend_tls:
          cert: /etc/pqgate/bank-client.pem
          key: /etc/pqgate/bank-client.key
```

## Top level

| Key | Default | Meaning |
| :-- | :-- | :-- |
| `admin.listen` | off | Address for `/metrics`, `/healthz`, `/readyz` and `POST /reload`. Bind it to localhost or a management network. |
| `log.file` | stderr | Write JSON logs to this file instead of stderr. The file rotates by size. |
| `log.max_size_mb` | 100 | Rotate the log file at this size. |
| `log.max_files` | 10 | Keep this many rotated files (`pqgate.log.1` is the newest). |
| `log.access` | false | Log one line per HTTP request, or per TCP connection on tcp and tls routes. |
| `drain_timeout` | 30s | How long to wait for open connections at shutdown, or when a reload removes a listener. |
| `listeners` | required | One or more listeners. |

`admin`, `log` and `drain_timeout` are read at start-up. Changing them needs a restart. pqgate logs a warning when a reload changes them.

## Listeners

| Key | Default | Meaning |
| :-- | :-- | :-- |
| `name` | required | Lower-case letters, digits, `-` and `_`. It labels logs and metrics, and a reload matches listeners by name. |
| `listen` | required | `host:port`. Use `:443` for every interface. |
| `policy` | `prefer` | `prefer`: post-quantum key exchange first, with classical ECDHE as a logged fallback. `require`: TLS 1.3 with post-quantum key exchange only. The policy covers both sides, clients and backends. |
| `proxy_protocol` | false | Require a PROXY protocol v1 or v2 header from a load balancer before TLS. Logs, `X-Forwarded-For` and metrics then show the real client. Connections without the header are refused. |
| `max_connections` | 10000 | Open connections allowed. Extra connections are closed at once and counted. |
| `handshake_timeout` | 10s | Time allowed for the PROXY header and the TLS handshake, and for HTTP request headers. |
| `idle_timeout` | 1h | tcp and tls routes: close a connection when nothing moves either way for this long. HTTP keep-alive connections close after 2 minutes idle. |
| `tls` | none | Omit `tls` for a plain listener, as in the outbound case. A plain listener needs https or tls backends. |
| `routes` | required | Where connections go. |

### `tls`

| Key | Meaning |
| :-- | :-- |
| `certificates` | One or more `{cert, key}` PEM pairs. The certificate file may hold the full chain. pqgate picks the certificate that matches the client's server name, falling back to the first. |
| `client_ca` | Require a client certificate signed by a CA in this PEM file (mutual TLS). |
| `client_crl` | Refuse client certificates listed in this CRL file (PEM, one or more CRLs, or one DER CRL). Every CRL must be signed by a `client_ca` certificate. pqgate checks the client's own certificate, not intermediates. |

pqgate reloads certificate, key and CRL files when they change on disk, so renewals need no restart or reload. It reads a broken or half-written file once, logs it, and keeps using the last good copy.

## Routes

| Key | Meaning |
| :-- | :-- |
| `sni` | Server names this route serves, such as `app.example` or `*.example`. A wildcard covers one label. Omit `sni` for the default route, which serves every other name and clients that send none. A name with no route and no default route is refused. |
| `to` | Backends, all with one scheme. `http://` and `https://` go through a reverse proxy; `tcp://` and `tls://` pass bytes through unchanged. A scheme with `s` means pqgate makes TLS to the backend, under the listener's policy. Several backends are used in turn (round robin). A backend that fails to connect is skipped for 10 seconds, and an HTTP request that could not reach one backend goes to the next. |
| `backend_tls.ca` | CA (PEM) for the backend's certificate. The default is the system roots. There is no option to skip verification. |
| `backend_tls.name` | Name to verify in the backend's certificate. The default is the host in `to`. |
| `backend_tls.cert`, `.key` | Client certificate for backends that require mutual TLS. |
| `forward_client_cert` | HTTP routes on a listener with `client_ca`: send the client's certificate to the backend in `Client-Cert` (RFC 9440) and its subject in `X-Client-Cert-Subject`. pqgate removes these headers from every incoming request, whether or not this is set, so a client cannot forge them. |
| `send_proxy` | tcp and tls routes: send a PROXY v1 or v2 header with the client's address to the backend. |

### HTTP behaviour

- **Headers:** pqgate sets `X-Forwarded-For`, `X-Forwarded-Host` and `X-Forwarded-Proto`. It replaces any of these sent by the client, so a client cannot inject an address.
- **Host:** when pqgate terminates TLS for clients, the backend gets the client's `Host`. On a plain listener, the outbound case, the backend gets its own host name.
- **Protocols:** clients may use HTTP/2. Backends get HTTP/1.1.

## Checking and reloading

```
pqgate check -config /etc/pqgate/pqgate.yaml
```

`pqgate check` loads every file the configuration names, without binding any port. It prints each listener, certificate and route, and flags certificates that expire within 30 days.

To reload, send SIGHUP (`systemctl reload pqgate`) or `POST /reload` to the admin address:
- Listeners whose name and address are unchanged keep their sockets, so no connection is refused.
- New listeners open, and removed ones drain.
- Open connections finish on the settings they started with.
- An invalid file is rejected as a whole, and the running configuration stays.
