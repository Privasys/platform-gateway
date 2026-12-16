// Package health exposes a health check and Prometheus metrics HTTP server.
package health

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"time"

	"github.com/Privasys/platform-gateway/internal/routetable"
	routesync "github.com/Privasys/platform-gateway/internal/sync"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Server serves health checks and Prometheus metrics.
type Server struct {
	table  *routetable.Table
	syncer *routesync.Syncer
	mux    *http.ServeMux
	token  string
}

// New creates a health/metrics server. A non-empty token is required, as
// "Authorization: Bearer <token>", on every request.
func New(table *routetable.Table, syncer *routesync.Syncer, token string) *Server {
	s := &Server{
		table:  table,
		syncer: syncer,
		mux:    http.NewServeMux(),
		token:  token,
	}

	s.mux.HandleFunc("/healthz", s.handleHealth)
	s.mux.HandleFunc("/readyz", s.handleReady)
	s.mux.Handle("/metrics", promhttp.Handler())

	return s
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	if s.token == "" {
		return s.mux
	}
	want := []byte("Bearer " + s.token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":      "ok",
		"routes":      s.table.Count(),
		"quarantined": s.table.QuarantinedCount(),
		"version":     s.table.Version(),
		"last_sync":   formatTime(s.syncer.LastSync()),
		"last_error":  formatError(s.syncer.LastError()),
		"syncs":       s.syncer.SyncCount(),
		"errors":      s.syncer.ErrorCount(),
	})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	// Ready if we have at least one successful sync
	if s.syncer.LastSync().IsZero() {
		w.WriteHeader(http.StatusServiceUnavailable)
		json.NewEncoder(w).Encode(map[string]string{
			"status": "not ready",
			"reason": "no successful sync yet",
		})
		return
	}

	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"status": "ready",
	})
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

func formatError(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
