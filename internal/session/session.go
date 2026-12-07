// Package session records what one visitor did to one trap: the
// credentials they tried, the commands they typed, the requests they
// sent.
package session

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// Kind classifies an event.
type Kind string

// Event kinds.
const (
	Connect    Kind = "connect"
	Login      Kind = "login"
	Command    Kind = "command"
	Request    Kind = "request"
	ClientInfo Kind = "client"
	Upload     Kind = "upload"
	Disconnect Kind = "disconnect"
)

// Event is one thing a visitor did.
type Event struct {
	At     time.Time `json:"at"`
	Kind   Kind      `json:"kind"`
	Text   string    `json:"text,omitempty"`
	User   string    `json:"user,omitempty"`
	Pass   string    `json:"pass,omitempty"`
	OK     bool      `json:"ok,omitempty"`
	Method string    `json:"method,omitempty"`
	Path   string    `json:"path,omitempty"`
	Agent  string    `json:"agent,omitempty"`
}

// Verdict is what classification concluded about a session.
type Verdict struct {
	Severity   string   `json:"severity"`
	Tags       []string `json:"tags"`
	Techniques []string `json:"techniques"`
	Notes      []string `json:"notes"`
}

// Record is the plain data of a session, safe to copy and serialise.
type Record struct {
	ID      string    `json:"id"`
	Trap    string    `json:"trap"`
	Service string    `json:"service"`
	Source  string    `json:"source"`
	Port    int       `json:"port"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Bytes   int       `json:"bytes"`
	Events  []Event   `json:"events"`
	Verdict Verdict   `json:"verdict"`
}

// Duration is how long the session lasted, or has lasted so far.
func (r Record) Duration() time.Duration {
	if r.End.IsZero() {
		return time.Since(r.Start)
	}
	return r.End.Sub(r.Start)
}

// Session is a record still being written by a trap.
type Session struct {
	mu sync.Mutex
	r  Record
}

// New starts a session.
func New(trap, service, source string, port int, at time.Time) *Session {
	return &Session{r: Record{ID: NewID(), Trap: trap, Service: service, Source: source, Port: port, Start: at.UTC(),
		Events: []Event{{At: at.UTC(), Kind: Connect}}}}
}

// NewID returns a short random identifier.
func NewID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ID is the session's identifier.
func (s *Session) ID() string { return s.r.ID }

// MaxEvents bounds how much one session records.
const MaxEvents = 500

// Add records an event; it reports false once the session is full.
func (s *Session) Add(e Event) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.r.Events) >= MaxEvents {
		return false
	}
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	s.r.Events = append(s.r.Events, e)
	return true
}

// Count adds to the byte counter.
func (s *Session) Count(n int) {
	s.mu.Lock()
	s.r.Bytes += n
	s.mu.Unlock()
}

// Close stamps the end time.
func (s *Session) Close(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.r.End = at.UTC()
	s.r.Events = append(s.r.Events, Event{At: s.r.End, Kind: Disconnect})
}

// SetVerdict stores a classification.
func (s *Session) SetVerdict(v Verdict) {
	s.mu.Lock()
	s.r.Verdict = v
	s.mu.Unlock()
}

// Snapshot returns a deep copy of the record.
func (s *Session) Snapshot() Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.r
	c.Events = append([]Event(nil), s.r.Events...)
	c.Verdict.Tags = append([]string(nil), s.r.Verdict.Tags...)
	c.Verdict.Techniques = append([]string(nil), s.r.Verdict.Techniques...)
	c.Verdict.Notes = append([]string(nil), s.r.Verdict.Notes...)
	return c
}
