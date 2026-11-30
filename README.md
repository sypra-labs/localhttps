# LocalHTTPS

LocalHTTPS gives applications running on your computer trusted local HTTPS
URLs, such as `https://api.localhost`. It is one Go executable: it runs the
background gateway, reverse proxy, local certificate authority (CA), CLI, and
browser dashboard. It does not require Caddy, nginx, Docker, DNS changes, or a
hosts-file entry.

```text
Browser -> https://api.localhost -> LocalHTTPS -> http://127.0.0.1:8081
```

`*.localhost` resolves to the same computer as the browser. LocalHTTPS binds
only loopback listeners and permits only loopback TCP upstreams.

## Features

- Trusted, per-host TLS certificates minted on demand from a local CA.
- Persistent manual routes, for example `api.localhost` to `127.0.0.1:8081`.
- A dark browser dashboard and an equivalent local CLI for personal mode.
- Optional backend Host rewriting with `--clean-url`.
- Loopback TCP lease announcements and macOS/Linux Unix-domain socket routes.
- Direct, on-demand Unix-socket discovery on macOS and Linux.
- Named personal namespaces and revocable route-management delegates.
- Linux-only system gateway with peer-credential-authenticated user delegation.
- Explicit CA initialization, trust installation, diagnostics, issuer renewal,
  root rotation, and removal.

## Platform support

| Capability | Windows | macOS | Linux |
|---|---|---|---|
| Personal daemon, CLI, dashboard, manual routes | Yes | Yes | Yes |
| HTTP-to-HTTPS redirect on port 80 | Yes, when available | Yes, usually needs elevation | Yes, usually needs elevation |
| TCP lease announcements | Yes | Yes | Yes |
| Unix-socket upstreams and direct discovery | No | Yes | Yes |
| Owner-only Unix control/router sockets | No | Yes | Yes |
| Privileged system gateway | No | No | Yes |

## Quick start

### 1. Install from source or GitHub

LocalHTTPS requires Go 1.24 or newer.

Clone, build, and run it from the repository:

```sh
git clone https://github.com/sypra-labs/localhttps.git
cd localhttps
go build -o localhttps .
```

On Windows PowerShell, use:

```powershell
go build -o localhttps.exe .
.\localhttps.exe start
```

On macOS or Linux:

```sh
./localhttps start
```

Alternatively, install directly from GitHub into your Go binary directory:

```sh
go install github.com/sypra-labs/localhttps@latest
localhttps start
```

For development without building a binary, run commands from a clone with
`go run .`:

```sh
go run . start
go run . expose api --to http://127.0.0.1:8081
```

### 2. Trust the local CA

Starting a personal daemon creates the CA if one does not already exist. Trust
its root certificate before opening application URLs:

```sh
localhttps trust
```

The command uses `certutil -user` on Windows, the login keychain on macOS, and
the supported system trust-store updater on Debian/Ubuntu or Fedora/RHEL Linux.
It can prompt for `sudo` on Linux. Firefox may use a separate certificate store;
run `localhttps trust-guide` for its certificate path and manual steps.

Restart open browsers after changing trust. Confirm the gateway is healthy:

```text
https://localhttps.localhost/healthz
https://localhttps.localhost/readyz
```

`healthz` means the process is alive. `readyz` is `503` while startup or
shutdown draining is in progress.

### 3. Expose an application

Start an application on loopback, then create a route:

```sh
localhttps expose api --to http://127.0.0.1:8081
```

Open `https://api.localhost`. Manage routes with:

```sh
localhttps list
localhttps remove api
```

Or use the dashboard at `https://localhttps.localhost` while running in
personal or UI mode.

## Everyday usage

### Daemon lifecycle

`start` launches a single background daemon for the current user and namespace.
`daemon` runs it in the foreground; `serve` is an alias for `daemon`.

```sh
localhttps start
localhttps status
localhttps stop

# foreground, useful while developing LocalHTTPS itself
localhttps daemon
```

Logs are written to `localhttps.log` in the data directory. A daemon lock
prevents two gateways from owning the same namespace. If a previous process
crashed, unreachable runtime state is removed before a new daemon publishes its
state; the lock itself is never removed by client recovery.

### Ports

Defaults:

| Listener | Default |
|---|---:|
| HTTPS gateway | 443 |
| HTTP-to-HTTPS redirect | 80 |
| Personal control API | 49543 |

HTTPS and control ports must be `1` through `65535`. The redirect port may be
`0` to disable it. Active TCP listeners must not share a port. If standard ports
are unavailable, use a high port:

```sh
localhttps start --port 8443 --http-port 0
```

Then use `https://api.localhost:8443`. With the redirect disabled, explicitly
include both `https://` and `:8443`.

### Manual routes and Host behavior

Route names are lowercase DNS labels: `api`, `web-2`, and `my-app` are valid.
`localhttps` is reserved for the dashboard.

Supported upstreams:

```text
http://localhost:3000
http://127.0.0.1:8081
http://[::1]:9000
https://localhost:8443
http+unix:///absolute/path/api.sock    # macOS and Linux only
```

By default, the backend receives the public `Host` value, for example
`api.localhost`. Use `--clean-url` when a backend requires its configured
upstream authority instead:

```sh
localhttps expose api --to http://127.0.0.1:8081 --clean-url
```

With that option, the backend receives `127.0.0.1:8081` as `Host`. The same
setting appears as **Rewrite Host to upstream** in the dashboard. It only
applies to a persistent manual route.

### Dashboard and interface modes

Personal mode is the default and enables both dashboard and CLI route controls.

```sh
localhttps start                    # CLI and dashboard
localhttps start --mode cli         # CLI only; no dashboard
localhttps start --mode ui          # dashboard; CLI route mutations disabled
```

The dashboard can add/remove manual routes, announce TCP leases, create/revoke
delegates, diagnose/install/renew/rotate/remove CA material, and stop the
daemon. It cannot initialize or start a stopped daemon; use `cert init` and
`start` from the CLI for those actions.

## Discovery and Unix sockets

### Explicit Unix-socket route

macOS and Linux applications can use an absolute Unix-domain socket:

```sh
localhttps expose api --to http+unix:///absolute/path/api.sock
```

Windows does not expose Unix-socket upstreams through LocalHTTPS; use a
loopback TCP listener there.

### Direct socket discovery

On macOS and Linux, ask LocalHTTPS for its private discovery directory:

```sh
localhttps socket-dir
```

Bind an application to the returned directory as `api.sock`. A request for
`https://api.localhost` then resolves that socket on demand. Direct discovery
does not write a persistent route and does not appear in `localhttps list` or
the dashboard. Manual routes and active TCP leases take precedence.

The directory is owner-only. Each request verifies the directory, socket type,
and socket owner before dialing; Linux also checks the connected server peer UID.

### TCP lease announcements

Use a lease when an application can announce itself after starting:

```sh
localhttps announce api --to http://127.0.0.1:3000 --lease 30s --keepalive
```

Leases are one second through five minutes and default to 30 seconds.
`--keepalive` renews until interrupted. The daemon periodically probes the
upstream and withdraws a lease that is unreachable before it expires.

## Namespaces and delegation

Set `LOCALHTTPS_NAMESPACE` to give a personal configuration its own routes,
tokens, socket directory, intermediate CA, and runtime state. HTTPS hostnames
and TCP ports remain machine-wide, so simultaneous namespaces need different
ports.

```sh
LOCALHTTPS_NAMESPACE=team-a localhttps start --port 8443 --http-port 0 --control-port 49544
LOCALHTTPS_NAMESPACE=team-a localhttps expose api --to http://127.0.0.1:3000
```

The namespace owner can create a revocable route-management delegate:

```sh
localhttps delegate create teammate
localhttps delegate list
localhttps delegate revoke teammate
```

The issued token is shown once. A delegate uses it with the owning daemon's TCP
control port:

```sh
LOCALHTTPS_DELEGATION_TOKEN=TOKEN \
LOCALHTTPS_CONTROL_PORT=49543 \
localhttps expose api --to http://127.0.0.1:3000
```

Delegates may list, add, remove, and announce routes. They cannot stop the
daemon, manage delegates, trust certificates, or access CA keys.

## Certificates and trust

Personal mode maintains one root CA and one `.localhost`-constrained
intermediate per namespace. Leaves are minted per hostname on demand. Leaves
renew during their final day; intermediates renew during their final 30 days.
The root is never silently replaced.

```sh
# inspect chain, expiry, and key-file permissions
localhttps cert diagnose

# explicit lifecycle operations; stop the matching daemon first
localhttps cert init
localhttps cert install
localhttps cert renew-issuer
localhttps cert rotate-root --confirm
localhttps cert remove --confirm
```

`cert init` refuses to replace a root. `cert install` trusts an existing root.
After `rotate-root`, start the daemon and run `localhttps trust` again. CA
removal deletes generated CA material but does not remove an old certificate
from browser or operating-system trust stores.

## Linux system mode

System mode is a foreground, root-owned Linux gateway:

```sh
sudo localhttps daemon --mode system
```

It intentionally has no dashboard, personal control API, manual routes,
personal direct discovery, or TCP leases. Its only user control surface is
`/run/localhttps/control.sock`, authenticated with Linux peer credentials.

Users register sockets they own:

```sh
localhttps system-register api --socket /run/user/1000/api.sock
```

This creates `https://api.alice.localhost` for Linux user `alice`. The account
name must be a lowercase DNS label. Socket ownership is checked at registration,
route resolution, and after the Unix connection is established.

To delegate all `NAME.alice.localhost` routes to a user-owned LocalHTTPS router:

```sh
# as alice, after starting a personal daemon on non-conflicting ports
localhttps system-delegate --personal

# or supply a specific user-owned router socket
localhttps system-delegate --socket /run/user/1000/localhttps-router.sock
localhttps system-delegate --remove
```

The system gateway rewrites `api.alice.localhost` to `api.localhost` when
forwarding to Alice's router. System registrations live only in memory and must
be registered again after the system daemon restarts.

The public system root is published at `/etc/localhttps/root-ca.crt`. Desktop
users trust it with `localhttps trust --system`; operators use commands such as
`sudo localhttps cert diagnose --system`.

## Security and reliability boundaries

- TCP upstreams accept only `localhost`, `127.0.0.1`, or `::1`. `localhost` is
  resolved at route creation and again immediately before every connection; all
  resolved addresses must be loopback.
- CA keys and control tokens are private, owner-controlled files. On Unix,
  unsafe permissions, ownership, symlinks, and non-regular files are rejected.
  Windows rejects unsafe path types and relies on the user configuration ACL.
- CA and configuration writes are staged, synced, and atomically renamed.
  Configuration recovery can restore a valid `.tmp` or `.bak` copy and retains
  a bad primary as `.corrupt-...` for diagnosis.
- Control requests accept one JSON object of at most 64 KiB. Unknown fields,
  malformed JSON, and trailing data are rejected.
- Dashboard POSTs require a same-origin HTTPS `Origin` and CSRF value. Dashboard
  responses include CSP, frame/content-type/referrer/permissions protections,
  and `Cache-Control: no-store`.
- The gateway accepts at most 128 in-flight proxied requests, 32 MiB request
  bodies, 64 KiB upstream response headers, and 32 connections per upstream.
- Browser and control responses use generic errors; internal causes are logged.
- Shutdown marks readiness false and gives active requests up to five seconds
  to finish. Idle proxy cache entries expire after five minutes.

## Data locations

| Platform | Personal configuration root |
|---|---|
| Windows | `%AppData%\localhttps` |
| macOS | `~/Library/Application Support/localhttps` |
| Linux | `$XDG_CONFIG_HOME/localhttps`, or `~/.config/localhttps` |

The directory contains routes, delegates, control token, runtime state, logs,
PKI files, and macOS/Linux socket directories. Linux system mode stores private
state under `/var/lib/localhttps` and its public root under
`/etc/localhttps/root-ca.crt`.

## Commands

```text
localhttps start [daemon options]
localhttps daemon [--port PORT] [--http-port PORT] [--control-port PORT] [--mode personal|system|cli|ui]
localhttps serve [daemon options]
localhttps stop | status
localhttps expose NAME --to UPSTREAM [--clean-url]
localhttps list | remove NAME
localhttps announce NAME --to LOOPBACK_URL [--lease DURATION] [--keepalive]
localhttps socket-dir | router-socket
localhttps delegate create|list|revoke [NAME]
localhttps trust [--system] | trust-guide
localhttps cert <init|install|diagnose|status|renew-issuer|rotate-root|remove> [--system] [--confirm]
localhttps system-register NAME --socket ABSOLUTE_SOCKET_PATH
localhttps system-delegate --socket ABSOLUTE_SOCKET_PATH | --personal | --remove
```

`socket-dir`, `router-socket`, and `http+unix` routes require macOS or Linux.
System commands and `trust --system` require Linux system mode.

## Development, CI, fuzzing, and dependency scans

GitHub Actions verifies modules, runs `go vet`, race-enabled tests, and builds
on Windows, macOS, and Linux. A Linux security job runs both fuzz targets and
`govulncheck`.

```sh
go test -race ./...
go test -fuzz=FuzzValidateUpstream -fuzztime=30s .
go test -fuzz=FuzzControlJSON -fuzztime=30s .
```

Run integrity and vulnerability checks locally:

```powershell
.\security-scan.ps1
```

```sh
sh security-scan.sh
```

## Troubleshooting

### A port is unavailable

Use a high HTTPS port and disable the redirect:

```sh
localhttps start --port 8443 --http-port 0
```

Open `https://name.localhost:8443`. Standard ports normally require elevation
on macOS and Linux.

### The browser reports an untrusted certificate

Run `localhttps trust`, restart the browser, then use `localhttps cert diagnose`
to inspect the personal chain. Firefox can need the manual import described by
`localhttps trust-guide`.

### A route returns `Upstream unavailable`

Confirm the app is still listening at the exact configured loopback URL or Unix
socket. For leases, start the app before announcing it; unreachable leases are
withdrawn automatically.

### The dashboard is missing

It is available only in personal and UI modes. CLI and Linux system modes do
not serve a dashboard by design.

### The app needs a different Host header

Recreate the route with `--clean-url`, or use the dashboard's **Rewrite Host to
upstream** option.
