# Deployment

## Release files

Each release on GitHub contains:

| File | For |
| :-- | :-- |
| `pqgate-linux-amd64`, `pqgate-linux-arm64` | Linux, static, no dependencies |
| `pqgate-windows-amd64.exe`, `pqgate-windows-arm64.exe` | Windows Server and Windows |
| `pqgate-darwin-amd64`, `pqgate-darwin-arm64` | macOS |
| `pqgate-fips-linux-amd64`, `pqgate-fips-linux-arm64`, `pqgate-fips-windows-amd64.exe` | Builds that start in FIPS 140-3 mode (Go Cryptographic Module v1.0.0) |
| `pqgate_VERSION_amd64.deb`, `pqgate_VERSION_arm64.deb` | Debian and Ubuntu |
| `pqgate-VERSION-1.x86_64.rpm`, `pqgate-VERSION-1.aarch64.rpm` | RHEL, Rocky, Alma, Oracle Linux, SUSE |
| `SHA256SUMS` | Checksums |

The container image is `ghcr.io/hopline-ai/pqgate:VERSION`, built for linux/amd64 and linux/arm64.

### Checking a download

GitHub Actions builds every file from the tagged commit. Check a download against the checksums:

```
sha256sum -c SHA256SUMS --ignore-missing
```

Releases built while the repository is public also carry signed build provenance (GitHub artifact attestations). They prove a file came from this repository's release workflow and was not changed after. GitHub creates attestations for private repositories only on Enterprise Cloud.

```
gh attestation verify pqgate-linux-amd64 --repo Hopline-AI/pqgate
gh attestation verify oci://ghcr.io/hopline-ai/pqgate:VERSION --repo Hopline-AI/pqgate
```

## Linux packages

```
sudo apt install ./pqgate_VERSION_amd64.deb      # or: sudo dnf install ./pqgate-VERSION-1.x86_64.rpm
```

The package installs:

| Path | |
| :-- | :-- |
| `/usr/bin/pqgate` | The binary |
| `/etc/pqgate/pqgate.yaml` | An example configuration, commented out. It is kept on upgrade. |
| `/usr/lib/systemd/system/pqgate.service` | The systemd unit |
| `/var/log/pqgate` | For `log.file`, if you use one; journald is the default |

It also creates a `pqgate` system user. The service isn't enabled or started, because it needs your configuration first:

```
sudo cp loans.pem loans.key /etc/pqgate/ && sudo chgrp pqgate /etc/pqgate/loans.* && sudo chmod 0640 /etc/pqgate/loans.*
sudoedit /etc/pqgate/pqgate.yaml
sudo pqgate check -config /etc/pqgate/pqgate.yaml
sudo systemctl enable --now pqgate
sudo systemctl reload pqgate            # after editing the configuration
journalctl -u pqgate -o cat -f          # logs
```

How the unit behaves:
- It runs `pqgate check` before every start, so a broken configuration never replaces a running one.
- It runs as `pqgate` with only `CAP_NET_BIND_SERVICE`, so it can bind ports below 1024.
- It has a read-only view of the system and no access to home directories.
- It waits up to 40 seconds for connections to drain on stop.

`systemd-analyze security pqgate` shows the full set of restrictions.

## Windows

Copy `pqgate-windows-amd64.exe` to `C:\Program Files\pqgate\pqgate.exe`. Write the configuration to `C:\ProgramData\pqgate\pqgate.yaml` with `log.file` set, for example `C:\ProgramData\pqgate\logs\pqgate.log`, because a service has no console. Then, as Administrator:

```
pqgate service install -config C:\ProgramData\pqgate\pqgate.yaml
Start-Service pqgate
```

The service:
- runs as LocalSystem, the Windows default;
- starts automatically at boot;
- restarts after a failure, up to three times a day;
- stops gracefully, draining connections.

`pqgate service install` checks the configuration before it installs anything.

To apply a configuration change without dropping connections, run `sc.exe control pqgate paramchange`. That is the service's equivalent of a reload, and a broken configuration leaves the running one in place, as on Linux. Remove the service with `pqgate service uninstall`.

## Containers

```
docker run -d --name pqgate -p 443:8443 \
  -v /etc/pqgate:/etc/pqgate:ro \
  ghcr.io/hopline-ai/pqgate:VERSION
```

The image is distroless and runs as a non-root user. Listen on a port above 1024 inside the container, as here `listen: ":8443"`, and map it. The default command is `run -config /etc/pqgate/pqgate.yaml`. Logs go to stdout and stderr.

In Kubernetes, run pqgate as a sidecar in the application's pod with `to: ["http://127.0.0.1:8080"]`. Use `/readyz` on the admin port as the readiness probe and `/healthz` as the liveness probe.

## Behind a load balancer

pqgate can sit behind an L4 load balancer: AWS NLB, F5 in TCP mode, HAProxy in `mode tcp`, or similar.
1. Turn on PROXY protocol on the load balancer: v2 on AWS NLB, `send-proxy-v2` on HAProxy, the PROXY iRule or profile on F5.
2. Set `proxy_protocol: true` on the listener, so logs and backends see real client addresses.
3. Point the load balancer's health check at `/readyz` on the admin port.

Don't put an L7 load balancer that terminates TLS in front of pqgate. It would make its own classical connection to the client, and pqgate's key exchange would protect only the hop behind it.

For high availability, run two or more instances. pqgate keeps no shared state, so any instance can serve any connection.

## FIPS 140-3

The `pqgate-fips-*` binaries are built with `GOFIPS140=v1.0.0`. They start in FIPS 140-3 mode and `pqgate version` shows `fips140=true`. All four post-quantum key exchanges work in that mode. Plain X25519 is not an approved fallback, so under `prefer` old clients fall back to P-256 or P-384. To use FIPS mode with the standard binary, start it with `GODEBUG=fips140=on`.
