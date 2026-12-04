# Operations

## Moving a service to post-quantum only

1. **Deploy with `policy: prefer`.**
   - Every client keeps working.
   - Each handshake is logged with its key exchange, and `"pq":false` marks the classical ones.
2. **Run through a full business cycle,** including month-end batch jobs and quarterly partner calls, so rarely-seen clients show up.
3. **Run the report:**
   ```
   pqgate report -since 720h /var/log/pqgate/pqgate.log*
   ```
   For each listener it lists the post-quantum share and every client IP or backend that made a classical handshake. It ends with a verdict on whether `require` would refuse anyone. `-format html` gives the same report as one self-contained page, and `-format json` gives it as JSON.
4. **Deal with each classical peer.** Upgrade it, put its traffic through its own pqgate, or keep a separate `prefer` listener for it until it can move.
5. **Switch to `policy: require` and reload.** Watch `pqgate_handshake_failures_total{reason=~"no_shared_group|protocol_version"}`.
6. **Keep the reports from steps 3 and 5.** Together they show an auditor that the traffic was measured before the change and confirmed after it.

If logs go to journald, run `journalctl -u pqgate -o cat --since -30d | pqgate report`. Pipe rotated gzip files through `zcat`.

## Logs

pqgate writes JSON, one object per line:
- `"msg":"tls"`: every completed handshake, on either side, with its key exchange group.
- `"msg":"handshake failed"`: every failed handshake, with a `reason`.
- `"msg":"request"` and `"msg":"connection"`: access records, written when `log.access` is on.
- Start-up, reload, certificate reloads, backend failures and shutdown.

Query strings are never logged.

| `reason` | Meaning | Usual fix |
| :-- | :-- | :-- |
| `no_shared_group` | The peer offers no key exchange the policy allows. Under `require`, it has no post-quantum support. | Upgrade the peer, or keep it on a `prefer` listener. |
| `protocol_version` | The peer offers only TLS versions the policy refuses: 1.0 or 1.1, or 1.2 under `require`. | Upgrade the peer. |
| `no_shared_cipher` | The peer offers only RSA key transport or CBC suites. | Upgrade the peer. |
| `client_cert_missing` | `client_ca` is set and the client sent no certificate. | Configure the client's certificate. |
| `bad_certificate` | A certificate failed verification, or a client certificate is revoked. | Check the CA files, names, expiry and the CRL. |
| `peer_rejected` | The other side refused the handshake. Outbound under `require`, this usually means the partner lacks post-quantum support. | Ask the partner, or use `prefer` for that route. |
| `timeout` | No handshake within `handshake_timeout`. | Look for slow or stalled clients. |
| `reset` | The peer reset the connection during the handshake; scanners and aborted clients do this. | Usually none. |
| `not_tls` | Plain HTTP or another protocol was sent to a TLS port. | Point the client at the right port. |

A TCP connection that closes before sending anything, like a load balancer's health check, is not logged.

## Metrics

With `admin.listen` set, `GET /metrics` serves the Prometheus text format.

| Metric | Labels | |
| :-- | :-- | :-- |
| `pqgate_handshakes_total` | listener, side, group, version, pq | Completed handshakes. `pq="false"` counts classical ones. |
| `pqgate_handshake_failures_total` | listener, side, reason | Failed handshakes, by the reasons above. |
| `pqgate_connections_active` | listener | Open client connections. |
| `pqgate_connections_total` | listener | Accepted client connections. |
| `pqgate_connections_rejected_total` | listener, reason | `limit`, `proxy_header` or `no_route`. |
| `pqgate_received_bytes_total`, `pqgate_sent_bytes_total` | listener | Client-side traffic, TLS included. |
| `pqgate_backend_up` | listener, backend | 0 while a backend is being skipped after a failure. |
| `pqgate_backend_errors_total` | listener, backend, stage | `connect`, `tls` or `proxy_header`. |
| `pqgate_http_requests_total` | listener, code | Proxied HTTP requests. |
| `pqgate_http_request_duration_seconds` | listener | Histogram, response body included. |
| `pqgate_certificate_expiry_timestamp_seconds` | listener, file | Expiry of each listener certificate. |
| `pqgate_client_crl_next_update_timestamp_seconds` | listener | When the client CRL is due to be replaced. |
| `pqgate_config_reloads_total` | result | `success` or `failure`. |
| `pqgate_build_info` | version, go_version, fips140 | Always 1. |

`GET /healthz` returns 200 while the process runs. `GET /readyz` returns 200 once every listener is bound, and 503 from the start of shutdown, so a load balancer stops sending new connections.

[`alerts.yml`](alerts.yml) has Prometheus alert rules for the cases worth waking someone for:
- a certificate within 14 days of expiry;
- a stale CRL;
- a backend that keeps failing;
- connections refused at the limit;
- a failed reload.

It also has a lower-priority rule for classical handshakes on a listener that is meant to be post-quantum only.

## Reloads and restarts

- **Reload** on SIGHUP, `systemctl reload pqgate`, or `POST /reload` (see [configuration](configuration.md#checking-and-reloading)).
- **Certificates and CRLs** reload by themselves when their files change.
- **Restart** for `admin`, `log` or `drain_timeout` changes, or to upgrade the binary. On SIGTERM, pqgate:
  1. reports not-ready;
  2. stops accepting connections;
  3. waits up to `drain_timeout` for open ones;
  4. exits.

  Run two instances behind a load balancer to restart without dropping traffic.

## Capacity

pqgate is a single Go process that uses every CPU. Measured on an Apple M-series laptop with pqgate 0.2.0:

- **Memory:** 14 MB at rest. With 5,000 idle TLS connections on a tcp route it used 379 MB, about 75 KB per open connection. With the default `max_connections` of 10,000, budget about 800 MB.
- **CPU:** a full TLS 1.3 handshake took 0.20 ms with X25519 and 0.29 ms with X25519MLKEM768. Both sides ran in one process with an ECDSA P-256 certificate. Session resumption, on by default, spares returning clients most of this.

Measure on your own hardware before sizing for peak.
