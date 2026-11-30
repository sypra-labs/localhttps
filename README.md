# LocalHTTPS

LocalHTTPS is one Go executable that runs a loopback-only HTTPS reverse proxy for local applications. It gives a local service a URL such as `https://api.localhost` without editing DNS or the hosts file.

The executable contains the daemon, CLI, browser dashboard, local certificate authority, reverse proxy, and discovery registry. It has no runtime dependency on another proxy.

## What runs where

LocalHTTPS supports Windows, macOS, and Linux in personal mode.

| Capability | Windows | macOS | Linux |
|---|---|---|---|
| Personal daemon, CLI, dashboard, manual routes | Yes | Yes | Yes |
| Automatic HTTPS redirect on port 80 | Yes, when the port is available | Yes, normally needs elevated privileges | Yes, normally needs elevated privileges |
| Unix-socket upstreams and discovery | No | Yes | Yes |
| TCP lease discovery | Yes | Yes | Yes |
| Private owner control socket | No | Yes | Yes |
| Linux system mode | No | No | Yes |

`*.localhost` resolves to the machine running the browser. LocalHTTPS listens only on `127.0.0.1` and `::1`, and accepts only loopback upstreams.

```text
https://api.localhost -> LocalHTTPS -> http://127.0.0.1:8081
```

## Requirements

- Go 1.24 or newer to build from source.
- A browser on the same machine.
- Permission to bind the selected ports. Port 443 and the optional HTTP redirect port 80 can require elevation on macOS and Linux.

## Build and start

Clone and build:

```sh
git clone git@github.com:sypra-labs/localhttps.git
cd localhttps
go build -o localhttps .
```

On Windows PowerShell:

```powershell
git clone git@github.com:sypra-labs/localhttps.git
cd localhttps
go build -o localhttps.exe .
.\localhttps.exe start
```

On macOS or Linux:

```sh
./localhttps start
```

`start` launches one background daemon for the current user and namespace. It writes logs to `localhttps.log` in LocalHTTPS's data directory. A lock prevents a second daemon from taking the same namespace.

If a previous daemon crashed, `start` and `daemon` remove an unreachable stale
runtime record before publishing a new one. They do not remove the daemon lock;
lock ownership remains the protection against two daemons sharing a namespace.

Check or stop it:

```sh
localhttps status
localhttps stop
```

For foreground operation, use `localhttps daemon`. `localhttps serve` is an alias for `daemon`.

### Ports

The defaults are HTTPS on `443`, HTTP-to-HTTPS redirect on `80`, and the personal control listener on `49543`.

HTTPS and control ports must be between `1` and `65535`. The HTTP redirect
port may be `0` to disable it. Active TCP listeners may not share a port, so
the HTTPS, enabled HTTP redirect, and personal control ports must be distinct.
LocalHTTPS rejects invalid or overlapping listener configuration before it
creates a daemon lock or opens any listener.

If standard ports are unavailable, this works on every supported platform:

```sh
localhttps start --port 8443 --http-port 0
```

Use `https://api.localhost:8443`. With `--http-port 0`, there is no port-80 redirect, so include both `https://` and `:8443` in the browser URL.

## Trust the local CA

Before opening an application URL, trust the root certificate created by the personal daemon:

```sh
localhttps trust
```

The command uses the following implemented platform mechanisms:

- Windows: `certutil -user` adds the root to the current user's Root store.
- macOS: `security add-trusted-cert` adds it to the login keychain.
- Debian/Ubuntu: installs the root through `update-ca-certificates` and may prompt for `sudo`.
- Fedora/RHEL: installs the root through `update-ca-trust` and may prompt for `sudo`.

Firefox can use a separate certificate store. If it still reports an untrusted issuer, import the path printed by:

```sh
localhttps trust-guide
```

Restart open browsers after trust changes. Verify the daemon with:

```text
https://localhttps.localhost/healthz
https://localhttps.localhost/readyz
```

`healthz` reports that the process is alive. `readyz` reports `503` while the daemon is starting or draining during shutdown.

## Personal mode routes

Personal mode is the default. It provides the dashboard at `https://localhttps.localhost`, the CLI, and persistent manual routes. Once the daemon is running, the dashboard and CLI both manage manual routes, TCP leases, delegates, diagnostics, issuer renewal, root rotation, CA removal, and daemon shutdown.

Start an application on a loopback address, then create a route:

```sh
localhttps expose api --to http://127.0.0.1:8081
```

Open `https://api.localhost`. List or remove persistent routes with:

```sh
localhttps list
localhttps remove api
```

By default, LocalHTTPS preserves the public `Host` header, so the backend sees
`api.localhost`. For a backend that expects its loopback/upstream authority,
opt in when creating the route:

```sh
localhttps expose api --to http://127.0.0.1:8081 --clean-url
```

`--clean-url` makes the backend receive the upstream authority (for example,
`127.0.0.1:8081`) as its `Host` header. The dashboard provides the same option
as **Rewrite Host to upstream**. This setting applies only to that manual route;
system namespace delegation keeps its explicit `<service>.localhost` rewrite.
The authenticated `POST /v1/routes` control request accepts the corresponding
boolean JSON property, `"cleanURL": true`.

Route names must be lowercase DNS labels such as `api`, `web-2`, or `my-app`. `localhttps` is reserved for the dashboard.

Supported upstream examples:

```text
http://localhost:PORT
http://127.0.0.1:PORT
http://[::1]:PORT
https://localhost:PORT
http+unix:///absolute/path/service.sock   (macOS and Linux only)
```

TCP upstreams must be loopback addresses; LAN and public-IP TCP upstreams are rejected. Unix-socket upstreams may use any absolute socket path on macOS and Linux. In personal mode, the socket must be owned by the LocalHTTPS user; Linux system mode verifies the delegated user's socket ownership.

For a TCP upstream, LocalHTTPS accepts only `localhost`, `127.0.0.1`, and
`::1`. It verifies that every address returned for `localhost` is loopback when
the route is created, then resolves and verifies it again immediately before
each proxy connection. This prevents a changed resolver result from directing a
request to a LAN or public address.

## Data locations

Personal-mode data is stored below the operating system's user configuration directory in a `localhttps` folder:

| Platform | Configuration root |
|---|---|
| Windows | `%AppData%\localhttps` |
| macOS | `~/Library/Application Support/localhttps` |
| Linux | `$XDG_CONFIG_HOME/localhttps`, or `~/.config/localhttps` |

The folder contains the route and delegate configuration, control token, logs, runtime state, socket directory on macOS/Linux, and PKI material. A named `LOCALHTTPS_NAMESPACE` is stored below `namespaces/NAME`. Linux system mode instead uses `/var/lib/localhttps` for private state and `/etc/localhttps/root-ca.crt` for its public root certificate.

On macOS and Linux, LocalHTTPS enforces owner-only permissions for its data,
PKI, and socket directories. CA private keys and the control token must be
owner-readable only (`0600`); certificates may be readable but cannot be
writable by group or other users. The daemon rejects symlinks, non-regular
files, unexpected ownership, and unsafe modes for those private files. Windows
uses the current user's configuration directory ACL and likewise rejects
symlink/non-regular private-file paths; portable Go does not expose a complete
Windows ACL inspection API.

CA certificate and key files are staged in the same private directory, synced,
and atomically renamed into place. An interrupted certificate write therefore
leaves either the previous complete file or the new complete file, never a
partially written file. Existing incomplete or mismatched CA material is
reported as invalid rather than being trusted.

### Interface modes

```sh
localhttps start                       # personal daemon with CLI and dashboard
localhttps start --mode cli            # no dashboard
localhttps start --mode ui             # dashboard; CLI route-management endpoints disabled
```

`status` and `stop` remain available in personal CLI and UI modes. UI mode does not accept CLI route-management operations such as `expose` or `remove`.

The dashboard has forms for route creation/removal, TCP lease announcements, delegate creation/revocation, certificate diagnostics, trust installation, issuer renewal, root rotation, CA removal, and daemon shutdown. Root rotation requires typing `ROTATE`; CA removal requires typing `REMOVE` and stops the daemon after removing CA files. A dashboard cannot initialize or start a daemon that is not running, so use the CLI for `cert init` and `start`.

The local control APIs accept one JSON object of at most 64 KiB. Unknown
fields, malformed JSON, and trailing values are rejected. CLI commands use the
same API and already send compatible requests.

## Proxy and dashboard limits

Each gateway allows at most 128 in-flight proxied requests. A request body is
limited to 32 MiB, an upstream response header block to 64 KiB, and each
upstream authority to 32 concurrent connections. The daemon also limits
incoming HTTP headers to 64 KiB and applies read, header, and idle timeouts to
all TCP and Unix-socket HTTP servers. Limit rejections use generic `413` or
`503` responses and log the internal reason.

The personal dashboard sends `Content-Security-Policy`, `X-Content-Type-Options`,
`X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control:
no-store` headers. Its policy permits only same-origin form submissions and the
inline stylesheet required by the built-in UI.

## Verification and dependency scanning

The standard test suite includes loopback gateway integration coverage on
Windows, macOS, and Linux. Run the race-enabled suite locally with:

```sh
go test -race ./...
```

Fuzz the URL and JSON request parsers for a bounded interval with:

```sh
go test -fuzz=FuzzValidateUpstream -fuzztime=30s .
go test -fuzz=FuzzControlJSON -fuzztime=30s .
```

Dependency integrity and vulnerability checks are available as root-level
scripts. They use the Go vulnerability database at scan time and do not add a
runtime dependency:

```powershell
.\security-scan.ps1
```

```sh
sh security-scan.sh
```

## Unix sockets on macOS and Linux

### Explicit socket route

Expose an HTTP service that listens on an absolute Unix-domain socket:

```sh
localhttps expose api --to http+unix:///absolute/path/api.sock
```

Windows does not support `http+unix` upstreams in this program; use a loopback TCP route there.

### Socket discovery

On macOS and Linux, an application can bind a socket in LocalHTTPS's private socket directory instead of creating a manual route:

```sh
localhttps socket-dir
```

If that command prints `/path/to/sockets`, bind the application to `/path/to/sockets/api.sock`. LocalHTTPS maps it to `https://api.localhost` when that hostname is requested.

The directory is owner-only. Socket discovery does not create a persistent registry entry or probe sockets in the background. For each request, LocalHTTPS verifies the directory, socket type, and socket owner, then performs the actual upstream dial. Linux also validates the connected server's peer UID. A manual route or active TCP lease with the same name takes precedence. Direct socket routes do not appear in `localhttps list` or the dashboard until you create a manual route for them.

## TCP lease discovery

TCP leases are available on Windows, macOS, and Linux. Start the loopback service first, then announce it:

```sh
localhttps announce api --to http://127.0.0.1:3000 --lease 30s --keepalive
```

`--keepalive` renews the lease until interrupted. Without it, the lease expires after the supplied duration. The accepted duration is one second through five minutes; the default is 30 seconds.

The daemon also performs bounded TCP liveness checks. A lease is removed if its upstream becomes unreachable, even before its expiry time. Persistent manual routes take precedence over discovered TCP routes.

## Namespaces and delegated personal access

Set `LOCALHTTPS_NAMESPACE` to create another personal configuration namespace:

```sh
LOCALHTTPS_NAMESPACE=team-a localhttps start --port 8443 --http-port 0 --control-port 49544
LOCALHTTPS_NAMESPACE=team-a localhttps expose api --to http://127.0.0.1:3000
```

Namespaces have separate route stores, tokens, socket directories, intermediate CAs, and runtime state. The HTTPS hostname and ports are still machine-wide, so use different ports for simultaneous namespaces.

The namespace owner can delegate route management:

```sh
localhttps delegate create teammate
```

The printed token is shown once. A delegate can use it with the owning daemon's TCP control port:

```sh
LOCALHTTPS_DELEGATION_TOKEN=TOKEN \
LOCALHTTPS_CONTROL_PORT=49543 \
localhttps expose api --to http://127.0.0.1:3000
```

Delegates can list, add, remove, and announce routes. They cannot stop the daemon, create or revoke delegates, trust certificates, or access CA keys. Revoke a delegate with `localhttps delegate revoke teammate`.

## Linux system mode

System mode is Linux-only and must run as root:

```sh
sudo localhttps daemon --mode system
```

It is a foreground root gateway. Stop it with a signal or manage it with an OS service manager.

System mode has no dashboard, personal control API, manual routes, personal socket discovery, or TCP lease discovery. Its only user-facing control surface is `/run/localhttps/control.sock`, which uses Linux peer credentials.

Each user registers a Unix socket that they own:

```sh
localhttps system-register api --socket /run/user/1000/api.sock
```

The resulting route is username-qualified, for example `https://api.alice.localhost`. The gateway verifies socket ownership when registering and before forwarding. It also verifies the connected Unix peer UID before opening a new upstream connection.

The Linux account name must already be a lowercase DNS label (letters, digits, and internal hyphens) because it becomes part of the hostname.

For a user-owned local router, delegate the entire username namespace once:

```sh
localhttps system-delegate --socket /run/user/1000/localhttps-router.sock
```

After delegation, `https://api.alice.localhost` and any other valid `NAME.alice.localhost` hostname are forwarded to that socket. LocalHTTPS rewrites the upstream `Host` header to `NAME.localhost`, so the user-owned router receives the ordinary service hostname. Revoke the namespace with:

```sh
localhttps system-delegate --remove
```

### Delegating to a personal LocalHTTPS router

On Linux, a personal daemon exposes an owner-only Unix router socket. This lets the Linux system gateway forward a user's delegated namespace into the same service-resolution pipeline that personal mode uses for manual routes, TCP leases, and direct socket discovery.

Start the personal daemon with ports that do not conflict with the system gateway. For example, as `alice`:

```sh
localhttps start --port 8443 --http-port 0 --control-port 49544
localhttps expose api --to http://127.0.0.1:3000
localhttps system-delegate --personal
```

The system gateway serves `https://api.alice.localhost` on its own HTTPS port. It forwards that request to Alice's private router socket and rewrites the router-facing host to `api.localhost`; Alice's personal daemon then resolves `api` normally. The personal router socket path can be inspected with `localhttps router-socket`.

The system root certificate is published at `/etc/localhttps/root-ca.crt`. Each desktop user must trust it:

```sh
localhttps trust --system
sudo localhttps cert diagnose --system
```

System registrations are kept only in memory and must be submitted again after the system daemon restarts.

## Certificate lifecycle and diagnostics

Personal mode creates one root CA and one `.localhost`-constrained intermediate per namespace. System mode keeps its CA under `/var/lib/localhttps` and publishes only its public root certificate.

Leaves are minted per hostname on demand. Leaves renew during their final day; intermediates renew during their final 30 days. A root CA is never silently replaced because replacement requires trusting a new root.

Inspect certificates, signatures, key permissions, and expiry without changing the CA:

```sh
localhttps cert diagnose
sudo localhttps cert diagnose --system
```

The command exits nonzero when it finds an invalid chain, mismatched key, unsafe key permissions (on Unix), or expired certificate.

### Explicit CA management

Automatic renewal is suitable for normal development use. Operators can also manage the persisted CA state explicitly. Stop the matching daemon first; CA-changing commands refuse to run while its daemon lock exists.

Initialize a CA before starting a daemon, then install its root in the platform trust store:

```sh
localhttps cert init
localhttps cert install
localhttps start
```

`cert init` refuses to replace an existing root. `cert install` trusts an existing root without creating one. The older `localhttps trust` command remains available and creates a personal CA if it is missing before installing trust.

```sh
localhttps stop
localhttps cert renew-issuer
localhttps start
```

`renew-issuer` creates a new constrained intermediate beneath the existing root. Existing host certificates are replaced lazily when requested after the daemon restarts. Browsers continue to trust the same root.

Root replacement changes the trust anchor and therefore requires an explicit confirmation:

```sh
localhttps stop
localhttps cert rotate-root --confirm
localhttps start
localhttps trust
```

The prior root certificate and key are retained beside the new files with a `.replaced-TIMESTAMP` suffix. Derived issuer and leaf certificates in the root scope are removed and recreated under the replacement root. For Linux system mode, stop the system daemon, run the command as root with `--system`, start the daemon again, then run `localhttps trust --system` for each desktop user.

To remove the generated LocalHTTPS CA files and all derived certificates, stop the daemon and confirm the removal:

```sh
localhttps stop
localhttps cert remove --confirm
```

Removal does not delete the old certificate from operating-system or browser trust stores. Remove that trust record manually if it is no longer wanted. On Linux system mode, use `sudo localhttps cert remove --system --confirm`; it also removes `/etc/localhttps/root-ca.crt`.

## Reliability behavior

- Personal configuration writes use an atomic primary file and retain a `.bak` copy.
- A valid `.tmp` or `.bak` configuration is restored after an interrupted or corrupt write; the damaged primary is preserved with a `.corrupt-...` suffix.
- Upstream proxy transports have bounded dial, TLS-handshake, response-header, and idle-connection timeouts.
- Idle proxy cache entries are removed after five minutes.
- During shutdown, the daemon marks itself unready and allows in-flight HTTP requests up to five seconds to complete.
- Browser and control API errors use generic responses; operation context and underlying errors are written to the daemon log.

## Command reference

```text
localhttps start [daemon options]
localhttps daemon [--port PORT] [--http-port PORT] [--mode personal|system|cli|ui] [--control-port PORT]
localhttps serve [daemon options]
localhttps stop
localhttps status
localhttps expose NAME --to UPSTREAM [--clean-url]
localhttps list
localhttps remove NAME
localhttps announce NAME --to LOOPBACK_URL [--lease DURATION] [--keepalive]
localhttps socket-dir
localhttps router-socket
localhttps delegate create|list|revoke [NAME]
localhttps trust [--system]
localhttps trust-guide
localhttps cert <init|install|diagnose|status|renew-issuer|rotate-root|remove> [--system] [--confirm]
localhttps system-register NAME --socket ABSOLUTE_SOCKET_PATH
localhttps system-delegate --socket ABSOLUTE_SOCKET_PATH | --personal | --remove
```

`system-register`, `system-delegate`, and `trust --system` are Linux system-mode commands. `socket-dir`, `router-socket`, and `http+unix` upstreams require macOS or Linux.

## Troubleshooting

### `localhttps start` cannot bind a port

Use another HTTPS port on any platform:

```sh
localhttps start --port 8443 --http-port 0
```

Use `https://name.localhost:8443`. On macOS and Linux, standard ports normally require elevated privileges.

### Browser shows a certificate warning

Run `localhttps trust` for personal mode or `localhttps trust --system` for Linux system mode, then restart the browser. Use `localhttps cert diagnose` to inspect the personal chain.

### Route returns `Upstream unavailable`

Confirm that the application is still listening on exactly the loopback URL or Unix socket configured for the route. For a TCP lease, run the application before announcing it; unreachable lease targets are removed.

### Dashboard is unavailable

The dashboard is available only in personal or UI mode. It is intentionally absent in CLI and Linux system modes.
