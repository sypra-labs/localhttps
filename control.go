package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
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
	if err := ensurePrivateDirectory(dataDir); err != nil {
		return "", err
	}
	b, err := readOwnedFile(p, true)
	if err == nil {
		return validateControlToken(string(b))
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	t, err := randomToken()
	if err != nil {
		return "", err
	}
	if err := writeOwnedFile(p, []byte(t+"\n"), 0600, true); err != nil {
		return "", err
	}
	return t, nil
}

func validateControlToken(raw string) (string, error) {
	token := strings.TrimSpace(raw)
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != token {
		return "", errors.New("LocalHTTPS control token is invalid")
	}
	return token, nil
}

func bearerControlToken(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return ""
	}
	rawToken := strings.TrimPrefix(values[0], "Bearer ")
	if rawToken != strings.TrimSpace(rawToken) {
		return ""
	}
	token, err := validateControlToken(rawToken)
	if err != nil {
		return ""
	}
	return token
}

func tokensEqual(first, second string) bool {
	if len(first) != len(second) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(first), []byte(second)) == 1
}

type lifecycleControl struct {
	mode      string
	namespace string
	stop      func()
}

func controlHandler(m *Manager, token string, routesEnabled bool, lifecycle lifecycleControl) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		credential := bearerControlToken(r)
		owner := credential != "" && tokensEqual(credential, token)
		isDelegate := !owner && m.isDelegateToken(credential)
		if !owner && !isDelegate {
			respondError(w, http.StatusUnauthorized, "authenticate control request", nil)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/lifecycle/status":
			_ = json.NewEncoder(w).Encode(serviceInfo{Status: "running", Mode: lifecycle.mode, Namespace: lifecycle.namespace})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/lifecycle/stop":
			if !owner {
				respondError(w, http.StatusForbidden, "stop control request", nil)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			go lifecycle.stop()
		case owner && r.Method == http.MethodGet && r.URL.Path == "/v1/delegates":
			_ = json.NewEncoder(w).Encode(m.delegatesList())
		case owner && r.Method == http.MethodPost && r.URL.Path == "/v1/delegates":
			var request struct {
				Name string `json:"name"`
			}
			if err := decodeControlJSON(w, r, &request); err != nil {
				respondError(w, http.StatusBadRequest, "decode delegate creation", err)
				return
			}
			entry, rawToken, err := m.createDelegate(request.Name)
			if err != nil {
				respondError(w, http.StatusBadRequest, "create delegate", err)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(struct {
				delegate
				Token string `json:"token"`
			}{delegate: entry, Token: rawToken})
		case owner && r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/delegates/"):
			if err := m.removeDelegate(strings.TrimPrefix(r.URL.Path, "/v1/delegates/")); err != nil {
				respondError(w, http.StatusNotFound, "remove delegate", err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/services":
			_ = json.NewEncoder(w).Encode(m.serviceRoutes())
		case r.Method == http.MethodPost && r.URL.Path == "/v1/services":
			var request struct {
				Name         string `json:"name"`
				Upstream     string `json:"upstream"`
				LeaseSeconds int    `json:"leaseSeconds"`
			}
			if err := decodeControlJSON(w, r, &request); err != nil {
				respondError(w, http.StatusBadRequest, "decode service announcement", err)
				return
			}
			service, err := m.announceService(request.Name, request.Upstream, time.Duration(request.LeaseSeconds)*time.Second)
			if err != nil {
				respondError(w, http.StatusBadRequest, "announce service", err)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(service)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/services/"):
			m.removeService(strings.TrimPrefix(r.URL.Path, "/v1/services/"))
			w.WriteHeader(http.StatusNoContent)
		case routesEnabled && r.Method == http.MethodGet && r.URL.Path == "/v1/routes":
			_ = json.NewEncoder(w).Encode(m.routes())
		case routesEnabled && r.Method == http.MethodPost && r.URL.Path == "/v1/routes":
			var request struct {
				Name     string `json:"name"`
				Upstream string `json:"upstream"`
				CleanURL bool   `json:"cleanURL"`
			}
			if err := decodeControlJSON(w, r, &request); err != nil {
				respondError(w, http.StatusBadRequest, "decode route creation", err)
				return
			}
			route, err := m.addWithOptions(request.Name, request.Upstream, request.CleanURL)
			if err != nil {
				respondError(w, http.StatusBadRequest, "create route", err)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(route)
		case routesEnabled && r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/routes/"):
			if err := m.remove(strings.TrimPrefix(r.URL.Path, "/v1/routes/")); err != nil {
				respondError(w, http.StatusNotFound, "remove route", err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
}
