# Installing RuleHawk

RuleHawk is one binary with an embedded dashboard and a SQLite database. It
makes no outbound connections unless you configure a notification or SIEM
output, so it can run on an isolated management host.

## Release binary (Linux, macOS, Windows)

Every release on <https://github.com/nizartuanku/rulehawk/releases> carries
archives for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and
windows/amd64, plus `SHA256SUMS`. Check the archive before you run it:

```bash
V=0.2.0
curl -LO https://github.com/nizartuanku/rulehawk/releases/download/v$V/rulehawk-free-$V-linux-amd64.tar.gz
curl -LO https://github.com/nizartuanku/rulehawk/releases/download/v$V/SHA256SUMS
grep "rulehawk-free-$V-linux-amd64.tar.gz" SHA256SUMS | sha256sum -c -
tar xzf rulehawk-free-$V-linux-amd64.tar.gz
./rulehawk
```

Open <http://127.0.0.1:8426>. The database is `rulehawk.db` in the working
directory; choose another path with `-db /var/lib/rulehawk/rulehawk.db`.

## Docker

```bash
docker run -d -p 127.0.0.1:8426:8426 -v rulehawk-data:/data hexward/rulehawk:latest
```

## From source

```bash
git clone https://github.com/nizartuanku/rulehawk && cd rulehawk
CGO_ENABLED=1 go build -o rulehawk ./cmd/rulehawk
go test ./...
```

Go 1.24 or later and a C toolchain (CGO, for SQLite).

## Running it as a service

The dashboard has no login of its own and binds to `127.0.0.1` by default.
Reach it over an SSH tunnel (`ssh -L 8426:127.0.0.1:8426 host`), or put it
behind a reverse proxy that authenticates users before you bind it wider.

A minimal systemd unit:

```ini
[Unit]
Description=RuleHawk firewall config auditor
After=network.target

[Service]
User=rulehawk
ExecStart=/usr/local/bin/rulehawk -db /var/lib/rulehawk/rulehawk.db
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

## Licence key (Pro and Team)

Paid licences are sold on Whop. Save the key as `rulehawk-license.key` next to
the binary, or pass `-license /path/to/key`; validation is offline. An expired,
missing or unreadable key falls back to the free edition — it never stops the
audit.

Next: [USER-GUIDE.md](USER-GUIDE.md).
