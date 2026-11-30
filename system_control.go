package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
)

type peerContextKey struct{}

func peerUIDFromRequest(r *http.Request) (uint32, bool) {
	uid, ok := r.Context().Value(peerContextKey{}).(uint32)
	return uid, ok
}

func systemControlHandler(registry *systemServiceRegistry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, ok := peerUIDFromRequest(r)
		if !ok {
			respondError(w, http.StatusUnauthorized, "authenticate system control request", nil)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/system/namespace":
			if namespace, ok := registry.namespaceForUser(uid); ok {
				_ = json.NewEncoder(w).Encode(namespace)
				return
			}
			respondError(w, http.StatusNotFound, "read system namespace", nil)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/system/namespace":
			var request struct {
				SocketPath string `json:"socketPath"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				respondError(w, http.StatusBadRequest, "decode system namespace delegation", err)
				return
			}
			namespace, pattern, err := registry.delegateNamespace(uid, request.SocketPath)
			if err != nil {
				respondError(w, http.StatusBadRequest, "delegate system namespace", err)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(struct {
				systemNamespace
				Pattern string `json:"pattern"`
			}{systemNamespace: namespace, Pattern: pattern})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/system/namespace":
			if err := registry.removeNamespace(uid); err != nil {
				respondError(w, http.StatusNotFound, "remove system namespace", err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/system/services":
			_ = json.NewEncoder(w).Encode(registry.ListForUser(uid))
		case r.Method == http.MethodPost && r.URL.Path == "/v1/system/services":
			var request struct {
				Name       string `json:"name"`
				SocketPath string `json:"socketPath"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				respondError(w, http.StatusBadRequest, "decode system service registration", err)
				return
			}
			service, host, err := registry.register(uid, request.Name, request.SocketPath)
			if err != nil {
				respondError(w, http.StatusBadRequest, "register system service", err)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(struct {
				systemService
				Host string `json:"host"`
			}{systemService: service, Host: host})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/system/services":
			var request struct {
				Name string `json:"name"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				respondError(w, http.StatusBadRequest, "decode system service removal", err)
				return
			}
			if err := registry.remove(uid, request.Name); err != nil {
				respondError(w, http.StatusNotFound, "remove system service", err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})
}

func systemConnContext(ctx context.Context, conn net.Conn) context.Context {
	if uid, ok := peerUID(conn); ok {
		return context.WithValue(ctx, peerContextKey{}, uid)
	}
	return ctx
}
