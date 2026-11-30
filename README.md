# LocalHTTPS

LocalHTTPS gives local web services trusted, named HTTPS endpoints such as `https://test.localhost`.

It is a single Go binary: it contains a localhost-only reverse proxy, a small browser dashboard, a CLI, and a private local certificate authority. It has no runtime dependencies, does not modify DNS or the hosts file, and does not expose applications to a network.

## Project layout

- `main.go` — command dispatch only.
- `cli.go` — command-line commands and local client requests.
- `server.go` — listener lifecycle and runtime modes.
- `routes.go` — persistent route registry and upstream validation.
- `proxy.go` — host routing, reverse proxying, and HTTP-to-HTTPS redirects.
- `ca.go` — local CA and leaf-certificate lifecycle.
- `control.go` — authenticated loopback control API.
- `dashboard.go` — browser dashboard handlers and markup.

## What it does

```text
app.localhost  ->  HTTP 308 redirect  ->  https://app.localhost  ->  LocalHTTPS  ->  http://127.0.0.1:8081
```

`*.localhost` is a standard loopback namespace, so browsers resolve it to the machine running the browser. LocalHTTPS only accepts loopback upstreams (`localhost`, `127.0.0.1`, or `::1`).

By default, LocalHTTPS binds loopback port 80 and permanently redirects `*.localhost` HTTP requests to HTTPS on port 443. After a route is configured, typing `app.localhost` in a browser reliably opens `https://app.localhost` without relying on browser HTTPS-first settings.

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
| Both (default) | `localhttps serve` | Local development with CLI and browser dashboard. |
| CLI only | `localhttps serve --mode cli` | Terminals, headless systems, or teams that manage routes with scripts. |
| UI only | `localhttps serve --mode ui` | Developers who only want the browser dashboard. |

CLI-only mode does not expose the dashboard. UI-only mode does not start the local control API, so route changes are made through the dashboard. Both mode enables all interfaces.

### Start the gateway

```sh
localhttps serve
```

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

## CLI

```text
localhttps serve [--port 443] [--http-port 80] [--mode cli|ui] [--control-port 49543]
localhttps expose <name> --to http://127.0.0.1:8081
localhttps list
localhttps remove <name>
localhttps trust
localhttps trust-guide
```

Route names must be lowercase DNS labels, such as `test`, `api`, or `my-app`. `localhttps` is reserved for the dashboard.

## Security boundaries

- The HTTPS listener binds only to `127.0.0.1` and `::1`.
- The control API binds only to `127.0.0.1` and requires a locally stored bearer token.
- Upstreams must be loopback URLs; LAN and public addresses are rejected.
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
