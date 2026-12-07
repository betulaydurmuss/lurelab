// Package store keeps live and finished sessions, appends finished ones
// to a JSON-lines log and fans updates out to subscribers.
package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"sync"

	"github.com/betulaydurmuss/lurelab/internal/session"
	"github.com/betulaydurmuss/lurelab/internal/trap"
)

// Keep bounds how many finished sessions stay in memory.
const Keep = 5000

// Event is pushed to subscribers.
type Event struct {
	Type    string         `json:"type"` // start, event, end
	Session session.Record `json:"session"`
}

// Store is safe for concurrent use.
type Store struct {
	mu   sync.RWMutex
	live map[string]*session.Session
	done []session.Record
	log  *os.File
	subs map[chan Event]struct{}
}

// New returns an empty store. If path is set, finished sessions are
// appended there and earlier ones are loaded from it.
func New(path string) (*Store, error) {
	s := &Store{live: map[string]*session.Session{}, subs: map[chan Event]struct{}{}}
	if path == "" {
		return s, nil
	}
	recs, err := Load(path)
	if err != nil {
		return nil, err
	}
	s.done = recs
	if over := len(s.done) - Keep; over > 0 {
		s.done = s.done[over:]
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- the operator names the log
	if err != nil {
		return nil, err
	}
	s.log = f
	return s, nil
}

// Load reads a session log. A missing file is an empty log; a damaged
// line is skipped.
func Load(path string) ([]session.Record, error) {
	f, err := os.Open(path) // #nosec G304 -- the operator names the log
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []session.Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for sc.Scan() {
		var r session.Record
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.ID != "" {
			out = append(out, r)
		}
	}
	return out, sc.Err()
}

// Close closes the log.
func (s *Store) Close() error {
	if s.log == nil {
		return nil
	}
	return s.log.Close()
}

// Sink is the trap.Sink that feeds this store.
func (s *Store) Sink(u trap.Update) {
	rec := u.Session.Snapshot()
	s.mu.Lock()
	switch u.Type {
	case "start":
		s.live[rec.ID] = u.Session
	case "end":
		delete(s.live, rec.ID)
		s.done = append(s.done, rec)
		if over := len(s.done) - Keep; over > 0 {
			s.done = append(s.done[:0:0], s.done[over:]...)
		}
		if s.log != nil {
			if b, err := json.Marshal(rec); err == nil {
				_, _ = s.log.Write(append(b, '\n'))
			}
		}
	}
	s.mu.Unlock()
	s.broadcast(Event{Type: u.Type, Session: rec})
}

// Add records a finished session directly, as the demo history does.
func (s *Store) Add(r session.Record) {
	s.mu.Lock()
	s.done = append(s.done, r)
	s.mu.Unlock()
}

// All returns finished sessions oldest first, then live ones.
func (s *Store) All() []session.Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]session.Record(nil), s.done...)
	for _, l := range s.live {
		out = append(out, l.Snapshot())
	}
	return out
}

// Live returns sessions still connected.
func (s *Store) Live() []session.Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]session.Record, 0, len(s.live))
	for _, l := range s.live {
		out = append(out, l.Snapshot())
	}
	return out
}

// Get finds a session by ID, live or finished.
func (s *Store) Get(id string) (session.Record, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if l, ok := s.live[id]; ok {
		return l.Snapshot(), true
	}
	for i := len(s.done) - 1; i >= 0; i-- {
		if s.done[i].ID == id {
			return s.done[i], true
		}
	}
	return session.Record{}, false
}

// Subscribe returns a channel of events and a function that ends it.
func (s *Store) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 128)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.subs, ch)
			s.mu.Unlock()
			close(ch)
		})
	}
}

func (s *Store) broadcast(e Event) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- e:
		default: // a slow client misses an event rather than stalling a trap
		}
	}
}
