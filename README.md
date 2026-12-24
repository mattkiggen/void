# Void

A lightweight Pi-hole-style DNS network blocker, built with .NET 11 Native AOT, with an embedded web interface and SQLite persistence for query logs, blocklists, manual allow/block rules, and DNS settings.

![Void dashboard in the Tokyo Night theme, with a dithered black hole, query statistics and a one-hour timeline](docs/dashboard.png)

## Features

- **Single Native Binary**: Compiled ahead of time, with the web UI embedded. No .NET runtime needed on the machine that runs it.
- **DNS Server (UDP + TCP)**: Custom RFC 1035 wire parser/serializer.
- **SQLite Persistence (`void.db`)**: Stores all query logs, settings, blocklists, cached blocklist domains, and manual rules in `<data-dir>/void.db` (automatically migrates legacy `state.json` and `lists/*.list` on first startup).
- **Flexible Blocking Modes**:
  - `null` (default): returns `0.0.0.0` for `A`, `::` for `AAAA`, and `NODATA` for other record types (`HTTPS`, `TXT`, etc.).
  - `nxdomain`: returns `NXDOMAIN` (`RCODE 3`).
- **Rule Precedence**:
  1. Temporary or indefinite pause state
  2. Manual allowlist rules (exact or `*.domain.com` / include subdomains)
  3. Manual block rules (exact or `*.domain.com` / include subdomains)
  4. Subscribed remote blocklists
  5. Upstream DNS forwarding (`1.1.1.1:53`, `8.8.8.8:53` by default)
- **Blocklist Formats Supported**:
  - Hosts files (`0.0.0.0 domain.com`, `127.0.0.1 domain.com`, `::1 domain.com`, multiple hosts per line, inline `#` comments)
  - Plain domain lists (`ads.example.com`)
  - Wildcards (`*.example.com`)
  - AdGuard-style domain filters (`||example.com^`)
- **Embedded Web UI**: Terminal-style interface with dithered graphics, seven themes (`t`) and keyboard control (`:` lists every command).
  - **Dashboard**: KPI metrics, live black hole fed by your queries, 60-minute timeline, top blocked domains, top clients, quick pause/resume controls.
  - **Query Log**: Real-time filterable DNS query log with one-click **Block** / **Allow** buttons.
  - **Client Names**: Click any client IP in Top Clients or the Query Log to name it. The log can be searched by name. Names belong to the IP, so reserve addresses in your router's DHCP settings to keep them accurate.
  - **Blocklists**: Add custom URLs or one-click popular lists (StevenBlack, OISD Small, AdGuard DNS Filter, HaGeZi Light), toggle, refresh, or delete.
  - **Manual Rules**: Add/toggle/delete exact or wildcard allow and block rules.
  - **Settings & Test**: Configure upstream DNS servers, blocking mode, cache toggle/flush, auto-refresh interval, and test any domain live.

## Requirements

- **To build**: the [.NET 11 SDK](https://dotnet.microsoft.com/download/dotnet/11.0), plus a native toolchain for Native AOT (Xcode Command Line Tools on macOS, `clang` and `zlib1g-dev` on Debian/Ubuntu).
- **To run**: nothing extra on macOS. Linux needs the system SQLite and OpenSSL libraries (`libsqlite3-0` and `libssl3` on Debian/Ubuntu).

## Quick Start

### Development / Unprivileged Port (`:5300`)

```bash
dotnet run --project src/Void
```

Then open `http://localhost:8080` in your browser.

Test DNS resolution with `dig`:

```bash
dig @127.0.0.1 -p 5300 example.com
```

### Build Single Binary

```bash
make build
./void -dns-addr :5300 -http-addr :8080 -data-dir ./data
```

### Running on Standard DNS Port (`:53`)

Binding port `53` requires elevated privileges:

- **macOS**:
  ```bash
  sudo ./void -dns-addr :53 -http-addr :8080 -data-dir ./data
  ```
- **Linux** (grant bind capability without full root):
  ```bash
  sudo setcap 'cap_net_bind_service=+ep' ./void
  ./void -dns-addr :53 -http-addr :8080 -data-dir ./data
  ```

### Deploy to a Mac mini (LaunchDaemon)

Deploy Void to a remote Mac mini over SSH (auto-detects `arm64`/`amd64`, cross-compiles, installs `/usr/local/bin/void`, and registers `/Library/LaunchDaemons/com.void.dns.plist` on port `:53`):

```bash
make deploy HOST=user@<mac-mini-ip>
# Or invoke the script directly (add --copy-db to seed your local void.db):
./scripts/deploy-macos.sh user@<mac-mini-ip> --copy-db
```

Or install/uninstall locally on the Mac itself:

```bash
sudo ./scripts/install-macos.sh --binary ./void
sudo ./scripts/install-macos.sh --uninstall
```

### Running Alongside Colima (macOS)

When Colima runs with Apple's `vz` backend or `--network-address`, macOS `mDNSResponder` binds wildcard `*:53` for the VM bridge. To run Void on the same Mac, bind Void to your Mac's static LAN IP instead of wildcard `:53` (and optionally move the Web UI off `:8080`):

```bash
# Local install
make install-local DNS_ADDR=192.168.1.10:53 HTTP_ADDR=:8053

# Remote deploy
make deploy HOST=user@192.168.1.10 DNS_ADDR=192.168.1.10:53 HTTP_ADDR=:8053
```

Void sets `SO_REUSEADDR` on both its UDP and TCP DNS listeners so binding a specific LAN IP succeeds regardless of whether Void or Colima starts first. Point your Mac's DNS settings to its LAN IP (`192.168.1.10`) rather than `127.0.0.1` so both host and container lookups resolve through Void.

### CLI Flags & Environment Variables

| Flag | Env Var | Default | Description |
|---|---|---|---|
| `-dns-addr` | `VOID_DNS_ADDR` | `:5300` | UDP & TCP DNS listen address |
| `-http-addr` | `VOID_HTTP_ADDR` | `:8080` | Web UI & API listen address |
| `-data-dir` | `VOID_DATA_DIR` | `./data` | Directory for the SQLite database (`void.db`) |

## Configuring Devices or Router

1. Point your device's DNS settings (or your router's DHCP DNS server option) to the LAN IP address of the machine running Void (on port `53`).
2. Ensure the machine running Void uses a static LAN IP and that port `53` (UDP & TCP) is allowed through your local firewall.

## Running Tests

```bash
dotnet test --solution Void.slnx
```
