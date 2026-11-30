package main

import (
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"
)

type daemonHealth struct {
	startedAt time.Time
	ready     atomic.Bool
	draining  atomic.Bool
}

func newDaemonHealth() *daemonHealth { return &daemonHealth{startedAt: time.Now().UTC()} }

func (h *daemonHealth) healthy() bool { return h == nil || !h.draining.Load() }
func (h *daemonHealth) isReady() bool { return h == nil || (h.ready.Load() && !h.draining.Load()) }

func (h *daemonHealth) serve(w http.ResponseWriter, r *http.Request) {
	ready := h.isReady()
	status := http.StatusOK
	if r.URL.Path == "/readyz" && !ready {
		status = http.StatusServiceUnavailable
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Status    string    `json:"status"`
		Ready     bool      `json:"ready"`
		StartedAt time.Time `json:"startedAt"`
	}{Status: map[bool]string{true: "ok", false: "draining"}[h.healthy()], Ready: ready, StartedAt: h.startedAt})
}
