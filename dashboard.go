package main

import (
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const dashboardMaxRequestBody = 64 << 10

func setDashboardSecurityHeaders(w http.ResponseWriter) {
	headers := w.Header()
	headers.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("X-Frame-Options", "DENY")
	headers.Set("Referrer-Policy", "no-referrer")
	headers.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
	headers.Set("Cache-Control", "no-store")
}

func validDashboardOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	parsed, err := url.Parse(origin)
	return err == nil && parsed.Scheme == "https" && parsed.Host == r.Host && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" && hostWithoutPort(parsed.Host) == dashboardHost
}

func (g *gateway) dashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !validDashboardOrigin(r) {
			respondError(w, http.StatusForbidden, "validate dashboard origin", nil)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, dashboardMaxRequestBody)
		if err := r.ParseForm(); err != nil {
			respondError(w, http.StatusBadRequest, "parse dashboard form", err)
			return
		}
		if r.Form.Get("csrf") != g.csrf {
			respondError(w, http.StatusForbidden, "validate dashboard CSRF token", nil)
			return
		}
		var err error
		switch r.URL.Path {
		case "/routes":
			_, err = g.manager.addWithOptions(r.Form.Get("name"), r.Form.Get("upstream"), r.Form.Get("clean-url") == "on")
		case "/routes/remove":
			err = g.manager.remove(r.Form.Get("name"))
		case "/services":
			seconds, parseErr := strconv.Atoi(r.Form.Get("lease"))
			if parseErr != nil {
				err = fmt.Errorf("lease must be a whole number of seconds")
			} else {
				_, err = g.manager.announceService(r.Form.Get("name"), r.Form.Get("upstream"), time.Duration(seconds)*time.Second)
			}
		case "/delegates":
			entry, token, createErr := g.manager.createDelegate(r.Form.Get("name"))
			if createErr != nil {
				err = createErr
			} else {
				g.dashboardResult(w, "Delegate created", "Copy this token now; it is not shown again.", entry.Name+": "+token)
				return
			}
		case "/delegates/revoke":
			err = g.manager.removeDelegate(r.Form.Get("name"))
		case "/ca/diagnose":
			diagnostics, diagnoseErr := diagnoseCA(g.manager.dataDir)
			if diagnoseErr != nil {
				err = diagnoseErr
			} else {
				g.dashboardResult(w, "Certificate diagnostics", "", formatCADiagnostics(diagnostics))
				return
			}
		case "/ca/install":
			err = trustCertificate(filepath.Join(rootCADirectory(g.manager.dataDir), "root-ca.crt"))
		case "/ca/renew-issuer":
			err = g.renewIssuer()
		case "/ca/rotate-root":
			if r.Form.Get("confirm") != "ROTATE" {
				err = fmt.Errorf("type ROTATE to replace the root CA")
			} else {
				err = g.rotateRoot()
			}
		case "/ca/remove":
			if r.Form.Get("confirm") != "REMOVE" {
				err = fmt.Errorf("type REMOVE to delete LocalHTTPS CA files")
			} else if g.stop == nil {
				err = fmt.Errorf("daemon shutdown is unavailable")
			} else {
				g.dashboardResult(w, "CA removal scheduled", "The daemon is stopping after its CA files are removed. Remove the old root from browser or OS trust stores manually if desired.", "")
				go func() {
					_ = removeCA(g.manager.dataDir)
					g.stop()
				}()
				return
			}
		case "/lifecycle/stop":
			if g.stop == nil {
				err = fmt.Errorf("daemon shutdown is unavailable")
			} else {
				g.dashboardResult(w, "LocalHTTPS is stopping", "Existing requests have up to five seconds to complete.", "")
				go g.stop()
				return
			}
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			respondError(w, http.StatusBadRequest, "dashboard operation "+r.URL.Path, err)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, dashboardHTML,
		g.csrf, g.csrf, routeRows(g.manager.routes(), g.csrf),
		g.csrf, delegateRows(g.manager.delegatesList(), g.csrf),
		g.csrf, g.csrf, g.csrf, g.csrf, g.csrf, g.csrf,
	)
}

func (g *gateway) dashboardResult(w http.ResponseWriter, title, message, detail string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprintf(w, dashboardResultHTML, htmlEscape(title), htmlEscape(message), htmlEscape(detail))
}

func routeRows(routes []Route, csrf string) string {
	if len(routes) == 0 {
		return `<tr><td colspan="3" class="muted">No routes yet.</td></tr>`
	}
	var b strings.Builder
	for _, r := range routes {
		if r.Discovered {
			fmt.Fprintf(&b, `<tr><td><a href="https://%s.localhost">%s.localhost</a></td><td>%s <span class="muted">(discovered)</span></td><td></td></tr>`, htmlEscape(r.Name), htmlEscape(r.Name), htmlEscape(r.Upstream))
			continue
		}
		hostMode := "public Host"
		if r.CleanURL {
			hostMode = "upstream Host"
		}
		fmt.Fprintf(&b, `<tr><td><a href="https://%s.localhost">%s.localhost</a></td><td>%s <span class="muted">(%s)</span></td><td><form method="post" action="/routes/remove"><input type="hidden" name="csrf" value="%s"><input type="hidden" name="name" value="%s"><button>Remove</button></form></td></tr>`, htmlEscape(r.Name), htmlEscape(r.Name), htmlEscape(r.Upstream), hostMode, htmlEscape(csrf), htmlEscape(r.Name))
	}
	return b.String()
}

func delegateRows(delegates []delegate, csrf string) string {
	if len(delegates) == 0 {
		return `<tr><td colspan="2" class="muted">No delegates.</td></tr>`
	}
	var b strings.Builder
	for _, delegate := range delegates {
		fmt.Fprintf(&b, `<tr><td>%s</td><td><form method="post" action="/delegates/revoke"><input type="hidden" name="csrf" value="%s"><input type="hidden" name="name" value="%s"><button>Revoke</button></form></td></tr>`, htmlEscape(delegate.Name), htmlEscape(csrf), htmlEscape(delegate.Name))
	}
	return b.String()
}

func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(s)
}

const dashboardResultHTML = `<!doctype html><html><head><meta charset="utf-8"><meta name="color-scheme" content="dark"><title>LocalHTTPS</title><style>body{font:16px system-ui,sans-serif;max-width:900px;margin:3rem auto;padding:0 1rem;background:#0d1117;color:#e6edf3}a{color:#58a6ff}pre{white-space:pre-wrap;background:#161b22;padding:1rem;border-radius:8px}</style></head><body><h1>%s</h1><p>%s</p><pre>%s</pre><p><a href="/">Back to LocalHTTPS</a></p></body></html>`

const dashboardHTML = `<!doctype html><html><head><meta charset="utf-8"><meta name="color-scheme" content="dark"><title>LocalHTTPS</title><style>:root{color-scheme:dark}body{font:16px system-ui,sans-serif;max-width:1000px;margin:3rem auto;padding:0 1rem;background:#0d1117;color:#e6edf3}h1{margin-bottom:.25rem}h2{margin-top:2rem}.muted{color:#8b949e}form.inline{display:flex;flex-wrap:wrap;gap:.75rem;align-items:end;padding:1rem;background:#161b22;border:1px solid #30363d;border-radius:8px;margin:.75rem 0}label{display:grid;gap:.25rem;flex:1;min-width:160px;color:#c9d1d9}label.check{display:flex;align-items:center;gap:.5rem}input{padding:.55rem;background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:4px}input[type=checkbox]{width:1rem;height:1rem;padding:0}input:focus{outline:2px solid #58a6ff;outline-offset:1px}button{padding:.55rem .8rem;border:1px solid #238636;border-radius:4px;background:#238636;color:#fff;cursor:pointer}button:hover{background:#2ea043}.danger{background:#b42318;border-color:#b42318}table{border-collapse:collapse;width:100%%;margin-top:.75rem}td,th{text-align:left;padding:.7rem;border-bottom:1px solid #30363d}td form{margin:0}a{color:#58a6ff}.notice{background:#1c2128;border:1px solid #3d444d;color:#c9d1d9;padding:1rem;border-radius:8px;margin:1.5rem 0}</style></head><body><h1>LocalHTTPS</h1><p class="muted">Personal daemon controls</p><div class="notice">Routes are only reachable from this machine. Certificate changes are immediate in this daemon; root rotation requires browsers to trust the new root.</div><h2>Manual route</h2><form class="inline" method="post" action="/routes"><input type="hidden" name="csrf" value="%s"><label>Name<input required name="name" pattern="[a-z0-9-]+" placeholder="api"></label><label>Loopback upstream<input required name="upstream" placeholder="http://127.0.0.1:8081"></label><label class="check"><input type="checkbox" name="clean-url">Rewrite Host to upstream</label><button>Add route</button></form><p class="muted">By default the backend receives <code>api.localhost</code>. Enable host rewriting for backends that require their loopback or configured upstream Host.</p><h2>TCP lease</h2><form class="inline" method="post" action="/services"><input type="hidden" name="csrf" value="%s"><label>Name<input required name="name" pattern="[a-z0-9-]+" placeholder="api"></label><label>Loopback upstream<input required name="upstream" placeholder="http://127.0.0.1:3000"></label><label>Lease seconds<input required name="lease" value="30" pattern="[0-9]+"></label><button>Announce</button></form><h2>Routes</h2><table><thead><tr><th>HTTPS URL</th><th>Upstream</th><th></th></tr></thead><tbody>%s</tbody></table><h2>Delegates</h2><form class="inline" method="post" action="/delegates"><input type="hidden" name="csrf" value="%s"><label>Name<input required name="name" pattern="[a-z0-9-]+" placeholder="teammate"></label><button>Create delegate</button></form><table><thead><tr><th>Name</th><th></th></tr></thead><tbody>%s</tbody></table><h2>Certificates</h2><form class="inline" method="post" action="/ca/diagnose"><input type="hidden" name="csrf" value="%s"><button>Diagnose</button></form><form class="inline" method="post" action="/ca/install"><input type="hidden" name="csrf" value="%s"><button>Install trust</button></form><form class="inline" method="post" action="/ca/renew-issuer"><input type="hidden" name="csrf" value="%s"><button>Renew issuer</button></form><form class="inline" method="post" action="/ca/rotate-root"><input type="hidden" name="csrf" value="%s"><label>Type ROTATE<input required name="confirm"></label><button class="danger">Rotate root</button></form><form class="inline" method="post" action="/ca/remove"><input type="hidden" name="csrf" value="%s"><label>Type REMOVE<input required name="confirm"></label><button class="danger">Remove CA and stop</button></form><h2>Daemon</h2><form class="inline" method="post" action="/lifecycle/stop"><input type="hidden" name="csrf" value="%s"><button class="danger">Stop daemon</button></form></body></html>`
