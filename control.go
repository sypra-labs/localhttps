package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func ensureToken(dataDir string) (string, error) {
	p := filepath.Join(dataDir, "control.token")
	b, err := os.ReadFile(p)
	if err == nil {
		return strings.TrimSpace(string(b)), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	t, err := randomToken()
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(p, []byte(t+"\n"), 0600); err != nil {
		return "", err
	}
	return t, nil
}

func controlHandler(m *Manager, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/routes":
			_ = json.NewEncoder(w).Encode(m.routes())
		case r.Method == http.MethodPost && r.URL.Path == "/v1/routes":
			var request struct {
				Name     string `json:"name"`
				Upstream string `json:"upstream"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			route, err := m.add(request.Name, request.Upstream)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(route)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/routes/"):
			if err := m.remove(strings.TrimPrefix(r.URL.Path, "/v1/routes/")); err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
}
