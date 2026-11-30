# LocalHTTPS

LocalHTTPS gives local web services trusted, named HTTPS endpoints such as `https://test.localhost`.

It is a single Go binary: it contains a localhost-only reverse proxy, a small browser dashboard, a CLI, and a private local certificate authority. It has no runtime dependencies, does not modify DNS or the hosts file, and does not expose applications to a network.

## Project layout

- `main.go` — command dispatch only.
- `cli.go` — command-line commands and local client requests.
- `server.go` — listener lifecycle and runtime modes.
- `routes.go` — persistent route registry and upstream validation.
- `registry.go` — common service-source registry and source precedence.
- `proxy.go` — host routing, reverse proxying, and HTTP-to-HTTPS redirects.
- `system_registry.go` — Linux system-mode delegated socket registry.
- `ca.go` — local CA and leaf-certificate lifecycle.
- `control.go` — authenticated loopback control API.
- `dashboard.go` — browser dashboard handlers and markup.

## What it does

```text
app.localhost  ->  HTTP 308 redirect  ->  https://app.localhost  ->  LocalHTTPS  ->  http://127.0.0.1:8081
```

`*.localhost` is a standard loopback namespace, so browsers resolve it to the machine running the browser. LocalHTTPS only accepts loopback upstreams (`localhost`, `127.0.0.1`, or `::1`).

By default, LocalHTTPS binds loopback port 80 and permanently redirects `*.localhost` HTTP requests to HTTPS on port 443. After a route is configured, typing `app.localhost` in a browser reliably opens `https://app.localhost` without relying on browser HTTPS-first settings.

### Built-in CA and TLS termination

LocalHTTPS creates one private root CA per user installation and keeps its key in the local configuration directory. Each LocalHTTPS namespace receives its own intermediate CA, signed by that root and name-constrained to `.localhost`; the intermediate cannot issue certificates outside that namespace's local-hostname boundary. TLS is terminated by LocalHTTPS on the loopback HTTPS listener; the proxied connection to the configured loopback upstream stays HTTP or HTTPS exactly as configured.

Leaf certificates are not shared wildcard certificates. When a browser first requests `app.localhost` through TLS/SNI, LocalHTTPS mints an exact certificate for that host, serves the leaf, constrained intermediate, and local root chain, and caches it locally for up to 30 days. The root CA must be trusted once on the development machine with `localhttps trust` before browsers will accept those on-demand certificates.

When upgrading an existing LocalHTTPS installation, its trusted root remains valid. On the next request, cached direct-root leaf certificates are automatically reissued through the constrained intermediate.

## Install from GitHub

Prerequisite: Go 1.24 or newer.

Install the current default branch directly from GitHub:

```sh
go install github.com/sypra-labs/localhttps@latest
```

Ensure Go's bin directory is on your `PATH`, then verify the install:

```sh
localhttps help
```

## Run from source

Clone the repository, build the binary, then start the gateway from the project directory:

```sh
git clone git@github.com:sypra-labs/localhttps.git
cd localhttps
go build -o localhttps .
./localhttps serve
```

On Windows, use PowerShell and start the built binary with:

```powershell
git clone git@github.com:sypra-labs/localhttps.git
cd localhttps
go build -o localhttps.exe .
.\localhttps.exe serve
```

For a development-only run without creating a binary, use `go run . serve`. Once it is running, follow the [certificate setup](#certificate-setup) section, then open `https://localhttps.localhost`.

No package installer, system service, or external proxy is required. The same Go source and binary support Windows, macOS, and Linux.

## Choose an interface mode

Start the gateway in the mode that suits the installation environment:

| Mode | Command | Use case |
|---|---|---|
| Personal (default) | `localhttps serve` or `localhttps serve --mode personal` | Per-user gateway with CLI and browser dashboard. |
| System | `sudo localhttps serve --mode system` | Linux-only privileged gateway with peer-authenticated per-user socket registration. |
| CLI only | `localhttps serve --mode cli` | Personal mode compatibility shortcut for terminals/headless systems. |
| UI only | `localhttps serve --mode ui` | Personal mode compatibility shortcut for the browser dashboard. |

CLI-only mode does not expose the dashboard. UI-only mode disables CLI route-management endpoints, while retaining a private authenticated loopback lifecycle endpoint for `start`, `status`, and `stop`. System mode requires Linux and root privileges; it adds a peer-authenticated system control socket. The default personal mode enables both personal interfaces.

### Start the gateway

```sh
localhttps serve
```

To manage it as a background local service instead, use:

```sh
localhttps start
localhttps status
localhttps stop
```

`start` launches the same gateway in the background and writes its output to `localhttps.log` in LocalHTTPS's per-user configuration directory. `stop` asks the running gateway to shut down gracefully through its authenticated loopback control endpoint. These commands manage LocalHTTPS itself; they never start or stop your application processes.

The default URL is `https://localhttps.localhost`. The default HTTPS port is `443`.

On macOS and Linux, binding ports 80 and 443 normally needs elevated installation or a privileged helper. For a no-admin development session, run:

```sh
localhttps serve --port 8443 --http-port 0
```

Then use URLs with `:8443`, for example `https://test.localhost:8443`.

## Certificate setup

On first start, LocalHTTPS creates a root certificate at its per-user configuration directory. Trust it before opening an app URL, otherwise the browser will correctly show a certificate safety warning:

```sh
localhttps trust
```

`trust` uses the native per-user trust store on Windows and macOS. On Linux it uses the platform certificate updater and may ask for `sudo`. Restart any browser that was already open after the command completes.

For the certificate location and manual steps, run:

```sh
localhttps trust-guide
```

The command prints the exact certificate path and platform-specific setup directions. Trust this root certificate only on development machines you control. It is generated locally, and its private key never leaves the machine.

Quick guide:

- **Windows:** open the root certificate, choose **Install Certificate** → **Current User** → **Trusted Root Certification Authorities**.
- **macOS:** import it into the **login** keychain with Keychain Access and set it to **Always Trust**.
- **Debian/Ubuntu:** copy it to `/usr/local/share/ca-certificates/` and run `sudo update-ca-certificates`.
- **Fedora/RHEL:** copy it to `/etc/pki/ca-trust/source/anchors/` and run `sudo update-ca-trust`.
- **Firefox:** may use its own certificate store; import it under Settings → Privacy & Security → Certificates → Authorities.

Restart the browser after adding trust. Open `https://localhttps.localhost/healthz` to verify the installation.

## Add a route manually

Start your application on a loopback address, then create its HTTPS route:

```sh
localhttps expose test --to http://127.0.0.1:8081
```

Open `https://test.localhost` in a browser. With the no-admin `--port 8443` option, open `https://test.localhost:8443` instead.

The same actions are available from the basic dashboard at `https://localhttps.localhost` when running in UI or both mode.

### Unix-domain socket upstreams

On macOS and Linux, an HTTP service listening on a Unix-domain socket can be exposed directly:

```sh
localhttps expose api --to http+unix:///absolute/path/to/api.sock
```

LocalHTTPS terminates browser TLS, then sends HTTP over the specified Unix socket. Socket paths must be absolute. This upstream type is unavailable on Windows; use a loopback TCP URL there.

### Automatic socket discovery

Unix services can self-register without creating a manual route. LocalHTTPS lazily maps a socket named `<app-name>.sock` in its private socket directory to `https://<app-name>.localhost`.

```sh
localhttps socket-dir
# Example output: /home/you/.config/localhttps/sockets
```

Have the application bind its HTTP server to the returned directory using the required name, for example `api.sock`. LocalHTTPS then discovers it on the first request to `https://api.localhost` and forwards HTTP over the socket. Socket routes also appear in the dashboard and `localhttps list` as socket discovery routes.

The directory is private to the current user. A manually configured CLI or dashboard route always takes precedence over a discovered socket with the same name. macOS and Linux support this mechanism natively. On Windows, use the equivalent loopback TCP pattern (`http://127.0.0.1:<port>`) with either the manual route flow or the TCP discovery registry below; Windows named pipes are not HTTP sockets and require an application-specific adapter.

### System-mode socket registration

Linux system mode provides a privileged gateway for multiple local users. A user registers their own service over the daemon's system Unix control socket:

```sh
sudo localhttps serve --mode system
localhttps trust --system
localhttps system-register api --socket /run/user/1000/api.sock
```

The daemon publishes only its public root certificate at `/etc/localhttps/root-ca.crt`; each desktop user should run `localhttps trust --system` once before using its routes. The private CA key stays in the daemon's private state directory. The daemon receives the caller's kernel peer UID, derives a unique hostname such as `u1000--api.localhost`, and verifies that the socket belongs to that UID before accepting the registration. Before each connection it checks the filesystem socket again and, on Linux, confirms the connected server's kernel peer UID before forwarding any HTTP. This two-stage proof prevents one user from registering, replacing, or serving another user's socket. System registrations are in-memory and must be submitted again after a system daemon restart. This is deliberately Unix/Linux-only; Windows requires a named-pipe ACL implementation before it can provide equivalent OS-peer authentication.

### Automatic loopback TCP discovery

Loopback TCP is supported on Windows, macOS, and Linux. TCP ports do not carry a hostname, so a service self-registers through LocalHTTPS's authenticated local registry with a short lease:

```sh
localhttps announce api --to http://127.0.0.1:3000 --lease 30s --keepalive
```

`--keepalive` renews the service lease until interrupted. An app can implement the same authenticated `POST /v1/services` heartbeat itself using the per-user LocalHTTPS control token; it sends `name`, `upstream`, and `leaseSeconds`. If heartbeats stop, the mapping automatically expires. This avoids port scanning and lets the daemon know the intended hostname. Manual CLI/dashboard routes win over both TCP and socket discoveries.

The daemon actively removes expired leases once per second. `GET /v1/services` returns the active leased services for authenticated diagnostics.

## Namespaces and multiple users

LocalHTTPS data is already separated by operating-system user. To create an additional isolated namespace for the same user, set `LOCALHTTPS_NAMESPACE` to a lowercase DNS label before running LocalHTTPS and its client commands:

```sh
LOCALHTTPS_NAMESPACE=team-a localhttps start
LOCALHTTPS_NAMESPACE=team-a localhttps socket-dir
```

Each namespace has its own constrained intermediate CA, control token, socket directory, route store, and discovery registry; the per-user root CA stays the common trust anchor. If multiple namespaces run at the same time, give each service distinct HTTPS, HTTP, and control ports with `localhttps start --port ... --http-port ... --control-port ...`.

Namespaces are per-user data isolation, not OS-identity routing. Loopback ports and `app.localhost` are machine-global, so one standard-port daemon should own a hostname at a time. On Linux, system mode supplies the distinct system-wide model: it uses OS peer credentials and user-qualified hostnames such as `u1000--app.localhost`. Windows and macOS remain personal-mode platforms until they have an equivalent peer-authenticated control transport.

### Delegating route management

The namespace owner can create a revocable, route-management delegate token:

```sh
localhttps delegate create teammate
```

The command prints the token once. A delegate uses it from their own account without access to the owner's CA key or primary control token:

```sh
LOCALHTTPS_DELEGATION_TOKEN=<shared-token> \
LOCALHTTPS_CONTROL_PORT=49543 \
localhttps expose api --to http://127.0.0.1:3000
```

Delegate tokens can list, add, remove, and announce routes in that namespace. They cannot trust certificates, stop the daemon, create further delegates, or access CA private keys. Owners can inspect and revoke access with `localhttps delegate list` and `localhttps delegate revoke teammate`.

Delegated manual route management requires a daemon running in the default `both` or explicit `cli` mode. Leased TCP announcements work in every mode because their local registry endpoint remains authenticated and available.

Delegation is capability-token based, not an assertion of the caller's operating-system identity. Keep tokens in each delegate's private credential store and revoke them immediately if exposed.

### Control channels

On Unix systems, owner commands use a private owner-only Unix control socket by default. The loopback TCP control listener remains available for delegates and for Windows, always requiring its bearer credential. Set `LOCALHTTPS_CONTROL_PORT` to select the owner daemon's TCP control port when connecting from another local user.

## CLI

```text
localhttps serve [--port 443] [--http-port 80] [--mode personal|system|cli|ui] [--control-port 49543]
localhttps start [serve options]
localhttps stop
localhttps status
localhttps expose <name> --to http://127.0.0.1:8081
localhttps announce <name> --to http://127.0.0.1:3000 [--lease 30s] [--keepalive]
localhttps delegate <create|list|revoke> [name]
localhttps list
localhttps remove <name>
localhttps socket-dir
localhttps system-register <name> --socket /absolute/path.sock
localhttps trust [--system]
localhttps trust-guide
```

Route names must be lowercase DNS labels, such as `test`, `api`, or `my-app`. `localhttps` is reserved for the dashboard.

## Security boundaries

- The HTTPS listener binds only to `127.0.0.1` and `::1`.
- The control API binds only to `127.0.0.1` and requires a locally stored bearer token.
- Upstreams must be loopback URLs; LAN and public addresses are rejected.
- On Unix, `http+unix:///absolute/path.sock` upstreams are supported in addition to loopback TCP URLs.
- On Unix, `<name>.sock` files in LocalHTTPS's private socket directory are lazily discovered as `<name>.localhost` routes.
- The Unix socket directory is owner-only (`0700`); discovered sockets must be real socket files owned by the current user.
- TCP discovery requires an authenticated, lease-based self-registration; arbitrary listening ports are never scanned.
- Delegates receive revocable route-management tokens; CA keys and lifecycle controls remain owner-only.
- On Unix, owner control uses an owner-only Unix socket; delegated and Windows control remains authenticated TCP.
- System mode derives user-qualified hostnames from Linux peer credentials, rechecks delegated socket ownership before dialing, and verifies the connected Unix peer before forwarding.
- The proxy manager reuses one reverse-proxy instance and transport per upstream/owner identity, while never sharing a delegated Unix-socket transport across users.
- The local CA has a unique root per installation. Leaf certificates last 30 days and renew automatically.
- This is a development tool, not an internet-facing reverse proxy.

## Troubleshooting

### The browser reports an untrusted certificate

Run `localhttps trust`, then fully restart the browser. Firefox can require a separate import; run `localhttps trust-guide` for its certificate path and manual steps.

### Port 80 or 443 is already in use or permission is denied

Run `localhttps serve --port 8443 --http-port 0` and include `:8443` in the URL. A portless `app.localhost` URL requires loopback ports 80 and 443. For a permanent standard-port installation, stop the conflicting local web server and install a platform service/privileged helper.

### A route returns “Upstream unavailable”

Verify that the app is running and listening on the exact loopback URL in the route. For example:

```sh
curl http://127.0.0.1:8081
./localhttps list
```

### The dashboard will not load

Start the gateway with `localhttps serve`, verify certificate trust, then visit `https://localhttps.localhost`. If running on a custom HTTPS port, include that port in the URL.

## Project status

This is an initial local-development implementation. Install it from GitHub with Go, run it in the interface mode that fits the environment, and start it manually or through your preferred OS-specific process manager.
