package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

func (g *gateway) dashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("csrf") != g.csrf {
			http.Error(w, "invalid form token", http.StatusForbidden)
			return
		}
		var err error
		switch r.URL.Path {
		case "/routes":
			_, err = g.manager.add(r.Form.Get("name"), r.Form.Get("upstream"))
		case "/routes/remove":
			err = g.manager.remove(r.Form.Get("name"))
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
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
	_, _ = fmt.Fprintf(w, dashboardHTML, g.csrf, routeRows(g.manager.routes(), g.csrf))
}
func routeRows(routes []Route, csrf string) string {
	if len(routes) == 0 {
		return `<tr><td colspan="3" class="muted">No routes yet.</td></tr>`
	}
	var b strings.Builder
	for _, r := range routes {
		if r.Discovered {
			fmt.Fprintf(&b, `<tr><td><a href="https://%s.localhost">%s.localhost</a></td><td>%s <span class="muted">(service discovery)</span></td><td></td></tr>`, htmlEscape(r.Name), htmlEscape(r.Name), htmlEscape(r.Upstream))
			continue
		}
		fmt.Fprintf(&b, `<tr><td><a href="https://%s.localhost">%s.localhost</a></td><td>%s</td><td><form method="post" action="/routes/remove"><input type="hidden" name="csrf" value="%s"><input type="hidden" name="name" value="%s"><button>Remove</button></form></td></tr>`, htmlEscape(r.Name), htmlEscape(r.Name), htmlEscape(r.Upstream), htmlEscape(csrf), htmlEscape(r.Name))
	}
	return b.String()
}
func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;").Replace(s)
}

const dashboardHTML = `<!doctype html><html><head><meta charset="utf-8"><meta name="color-scheme" content="dark"><title>LocalHTTPS</title><style>:root{color-scheme:dark}body{font:16px system-ui,sans-serif;max-width:900px;margin:3rem auto;padding:0 1rem;background:#0d1117;color:#e6edf3}h1{margin-bottom:.25rem}.muted{color:#8b949e}form.inline{display:flex;gap:.75rem;align-items:end;padding:1rem;background:#161b22;border:1px solid #30363d;border-radius:8px}label{display:grid;gap:.25rem;flex:1;color:#c9d1d9}input{padding:.55rem;background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:4px}input:focus{outline:2px solid #58a6ff;outline-offset:1px}button{padding:.55rem .8rem;border:1px solid #238636;border-radius:4px;background:#238636;color:#fff;cursor:pointer}button:hover{background:#2ea043}table{border-collapse:collapse;width:100%%;margin-top:2rem}td,th{text-align:left;padding:.7rem;border-bottom:1px solid #30363d}td form{margin:0}a{color:#58a6ff}.notice{background:#1c2128;border:1px solid #3d444d;color:#c9d1d9;padding:1rem;border-radius:8px;margin:1.5rem 0}</style></head><body><h1>LocalHTTPS</h1><p class="muted">Local HTTPS routes for services bound to localhost.</p><div class="notice">Routes are only reachable from this machine. Trust the LocalHTTPS root certificate before opening mapped URLs.</div><form class="inline" method="post" action="/routes"><input type="hidden" name="csrf" value="%s"><label>Name<input required name="name" pattern="[a-z0-9-]+" placeholder="test"></label><label>Local upstream<input required name="upstream" placeholder="http://127.0.0.1:8081"></label><button>Add route</button></form><table><thead><tr><th>HTTPS URL</th><th>Upstream</th><th></th></tr></thead><tbody>%s</tbody></table></body></html>`
