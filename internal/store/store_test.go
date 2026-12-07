package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/betulaydurmuss/lurelab/internal/session"
	"github.com/betulaydurmuss/lurelab/internal/trap"
)

func TestSinkLifecycleAndLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.jsonl")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	ch, cancel := s.Subscribe()
	defer cancel()

	sess := session.New("telnet", "telnet", "203.0.113.7", 1, time.Now())
	s.Sink(trap.Update{Type: "start", Session: sess})
	if len(s.Live()) != 1 {
		t.Fatal("live session missing")
	}
	sess.Add(session.Event{Kind: session.Command, Text: "uname -a"})
	s.Sink(trap.Update{Type: "event", Session: sess})
	sess.Close(time.Now())
	s.Sink(trap.Update{Type: "end", Session: sess})

	var types []string
	for range 3 {
		types = append(types, (<-ch).Type)
	}
	if types[0] != "start" || types[2] != "end" {
		t.Fatalf("events %v", types)
	}
	if len(s.Live()) != 0 || len(s.All()) != 1 {
		t.Fatal("ended session not moved to done")
	}
	if r, ok := s.Get(sess.ID()); !ok || len(r.Events) != 3 {
		t.Fatalf("get %+v", r)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	again, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Close() }()
	if all := again.All(); len(all) != 1 || all[0].Source != "203.0.113.7" {
		t.Fatalf("reload %+v", all)
	}
}

func TestLoadSkipsDamage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.jsonl")
	if err := os.WriteFile(path, []byte("{\"id\":\"a\"}\n{broken\n{\"id\":\"b\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recs, err := Load(path)
	if err != nil || len(recs) != 2 {
		t.Fatalf("%v %v", recs, err)
	}
	if recs, err := Load(filepath.Join(t.TempDir(), "none")); err != nil || recs != nil {
		t.Fatal("missing log must be empty")
	}
}

func TestAddAndMemoryOnly(t *testing.T) {
	s, err := New("")
	if err != nil {
		t.Fatal(err)
	}
	s.Add(session.Record{ID: "x"})
	if _, ok := s.Get("x"); !ok || s.Close() != nil {
		t.Fatal("add")
	}
}
