// Package server hosts the panel: a JSON API, a server-sent event stream
// and the embedded single-page UI.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/betulaydurmuss/lurelab/internal/attack"
	"github.com/betulaydurmuss/lurelab/internal/classify"
	"github.com/betulaydurmuss/lurelab/internal/report"
	"github.com/betulaydurmuss/lurelab/internal/session"
	"github.com/betulaydurmuss/lurelab/internal/store"
	"github.com/betulaydurmuss/lurelab/internal/trap"
)

// Meta describes the running instance to the panel.
type Meta struct {
	Version string        `json:"version"`
	Started time.Time     `json:"started"`
	Mode    string        `json:"mode"`
	Traps   []trap.Config `json:"traps"`
	Proxy   bool          `json:"proxy_protocol"`
	Log     string        `json:"log"`
}

// Options configure New.
type Options struct {
	Store *store.Store
	Log   *slog.Logger
	// Token, when set, must accompany every API request as a bearer token
	// or a token query parameter.
	Token     string
	Meta      Meta
	Heartbeat time.Duration
}

// Server is an http.Handler.
type Server struct {
	opt Options
	mux *http.ServeMux
}

// New wires the routes.
func New(opt Options) *Server {
	if opt.Heartbeat <= 0 {
		opt.Heartbeat = 15 * time.Second
	}
	s := &Server{opt: opt, mux: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	s.mux.Handle("GET /api/meta", s.guard(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, s.opt.Meta) }))
	s.mux.Handle("GET /api/summary", s.guard(s.summary))
	s.mux.Handle("GET /api/sessions", s.guard(s.sessions))
	s.mux.Handle("GET /api/sessions/{id}", s.guard(s.session))
	s.mux.Handle("GET /api/rules", s.guard(s.rules))
	s.mux.Handle("GET /api/stream", s.guard(s.stream))
	s.mux.Handle("GET /", uiHandler())
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	start := time.Now()
	s.mux.ServeHTTP(w, r)
	if s.opt.Log != nil && r.URL.Path != "/api/stream" {
		s.opt.Log.Debug("http", "method", r.Method, "path", r.URL.Path, "took", time.Since(start))
	}
}

func (s *Server) guard(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opt.Token != "" {
			got := r.URL.Query().Get("token")
			if v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
				got = v
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(s.opt.Token)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="lurelab"`)
				writeError(w, http.StatusUnauthorized, "missing or wrong token")
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		h(w, r)
	})
}

func (s *Server) summary(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, report.Build(s.opt.Store.All(), len(s.opt.Store.Live())))
}

// Line is a session without its events, for lists.
type Line struct {
	ID       string          `json:"id"`
	Trap     string          `json:"trap"`
	Service  string          `json:"service"`
	Source   string          `json:"source"`
	Start    time.Time       `json:"start"`
	End      time.Time       `json:"end"`
	Live     bool            `json:"live"`
	Events   int             `json:"events"`
	Logins   int             `json:"logins"`
	Commands int             `json:"commands"`
	First    string          `json:"first,omitempty"`
	Verdict  session.Verdict `json:"verdict"`
}

func line(r session.Record) Line {
	l := Line{ID: r.ID, Trap: r.Trap, Service: r.Service, Source: r.Source, Start: r.Start, End: r.End, Live: r.End.IsZero(), Events: len(r.Events), Verdict: r.Verdict}
	for _, e := range r.Events {
		switch e.Kind {
		case session.Login:
			l.Logins++
		case session.Command, session.Request, session.Upload, session.ClientInfo:
			l.Commands++
			if l.First == "" {
				l.First = e.Text
				if e.Kind == session.Request {
					l.First = e.Method + " " + e.Path
				}
			}
		}
	}
	if len(l.First) > 120 {
		l.First = l.First[:119] + "…"
	}
	return l
}

func (s *Server) sessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	svc, sev, tag, src := q.Get("service"), q.Get("severity"), q.Get("tag"), q.Get("source")
	needle := strings.ToLower(q.Get("q"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 2000 {
		limit = 300
	}
	all := s.opt.Store.All()
	out := []Line{}
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		rec := all[i]
		if (svc != "" && rec.Service != svc) || (sev != "" && rec.Verdict.Severity != sev) || (src != "" && rec.Source != src) ||
			(tag != "" && !slices.Contains(rec.Verdict.Tags, tag)) {
			continue
		}
		l := line(rec)
		if needle != "" && !strings.Contains(strings.ToLower(l.Source+" "+l.First+" "+strings.Join(l.Verdict.Tags, " ")), needle) {
			continue
		}
		out = append(out, l)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	rec, ok := s.opt.Store.Get(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such session")
		return
	}
	techs := []attack.Technique{}
	for _, id := range rec.Verdict.Techniques {
		if t, ok := attack.Lookup(id); ok {
			techs = append(techs, t)
		}
	}
	writeJSON(w, http.StatusOK, struct {
		session.Record
		Techniques []attack.Technique `json:"techniques"`
	}{rec, techs})
}

func (s *Server) rules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Rules      []classify.Rule    `json:"rules"`
		Tactics    []string           `json:"tactics"`
		Techniques []attack.Technique `json:"techniques"`
	}{classify.Rules, attack.Tactics, attack.All()})
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("X-Accel-Buffering", "no")
	events, cancel := s.opt.Store.Subscribe()
	defer cancel()
	if err := sse(w, "hello", map[string]int{"live": len(s.opt.Store.Live())}); err != nil {
		return
	}
	fl.Flush()
	beat := time.NewTicker(s.opt.Heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-beat.C:
			if _, err := fmt.Fprint(w, ": beat\n\n"); err != nil {
				return
			}
		case e, ok := <-events:
			if !ok {
				return
			}
			payload := struct {
				Line
				Last *session.Event `json:"last,omitempty"`
			}{Line: line(e.Session)}
			if n := len(e.Session.Events); n > 0 {
				payload.Last = &e.Session.Events[n-1]
			}
			if err := sse(w, "visit-"+e.Type, payload); err != nil {
				return
			}
		}
		fl.Flush()
	}
}

func sse(w http.ResponseWriter, event string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
