# pqgate

pqgate adds post-quantum TLS to software that can't be upgraded. Run it in front of an old service so clients connect to it with hybrid ML-KEM key exchange. Run it next to an old client so the client's calls to partners use post-quantum key exchange too.

Public websites behind a CDN usually have post-quantum key exchange already. The gaps are:
- internal services;
- partner and payment links;
- LDAP, message queues and custom TCP protocols;
- apps on Java, .NET or OpenSSL builds that are years old.

pqgate covers those without touching the app. You can use it to measure what is still classical, move it over, and then show an auditor the result.

## What it does

- **Post-quantum TLS on both sides.**
  - It supports X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 and MLKEM1024.
  - The `prefer` policy keeps old clients working and logs them; `require` refuses anything classical.
  - Both policies refuse TLS 1.0 and 1.1, RSA key transport and CBC suites.
- **Any protocol.**
  - HTTP goes through a reverse proxy, with HTTP/2 to clients.
  - Other TCP protocols pass through byte for byte.
  - One listener can serve many names, with SNI routing, wildcards and a certificate per name.
- **Production features.**
  - Load balancing across backends, with failover and passive health checks.
  - PROXY protocol, in from load balancers and out to backends.
  - Mutual TLS, with CRL checks and the client certificate forwarded to the backend (RFC 9440).
  - Connection limits, and idle and handshake timeouts.
- **Running it.**
  - Configuration is one YAML file, validated strictly, and reloads with no dropped connections.
  - Certificates and CRLs reload themselves when their files change.
  - Prometheus metrics and health endpoints, JSON logs with rotation, and graceful drain on shutdown.
- **Evidence.** Every handshake is logged with its key exchange. `pqgate report` turns those logs into a text, JSON or HTML report: the post-quantum share per service, and the clients that would break under `require`.
- **Packaging.** Single static binaries for Linux, Windows and macOS, with FIPS 140-3 builds. Also deb and rpm packages with a hardened systemd unit, a Windows service, and a container image.

## Quick start

From flags, for one service:

```
pqgate run -listen :443 -cert app.pem -key app.key -to http://127.0.0.1:8080
```

From a configuration file:

```
pqgate check -config /etc/pqgate/pqgate.yaml
pqgate run -config /etc/pqgate/pqgate.yaml
```

```yaml
admin: {listen: 127.0.0.1:9090}
listeners:
  - name: loans
    listen: ":443"
    tls:
      certificates: [{cert: /etc/pqgate/loans.pem, key: /etc/pqgate/loans.key}]
    routes:
      - to: ["http://10.0.1.5:8080", "http://10.0.1.6:8080"]
  - name: partner-api
    listen: 127.0.0.1:9000
    policy: require
    routes:
      - to: ["https://api.partner.example"]
```

After a week or a month of traffic, run the report:

```
pqgate report -since 720h /var/log/pqgate/pqgate.log*
```

## Documentation

- [Configuration](docs/configuration.md): every setting, with a full example.
- [Deployment](docs/deployment.md): packages, systemd, the Windows service, containers, load balancers, FIPS builds, and verifying releases.
- [Operations](docs/operations.md): the migration runbook, logs, metrics, alerts, reloads and capacity.
- [Security](docs/security.md): what pqgate protects, what it doesn't, and how to report a vulnerability.
- [Changelog](CHANGELOG.md).

## Building

```
go build .
go test -race ./...
```

Building needs Go 1.27 or later. The only dependencies are `go.yaml.in/yaml/v3` and, for the Windows service, `golang.org/x/sys`.

## Licence

[Apache-2.0](LICENSE). pqgate is built by Hopline; for help with a migration, write to contact@hopline.co.
