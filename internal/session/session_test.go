package session

import (
	"encoding/json"
	"testing"
	"time"
)

func TestLifecycle(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	s := New("telnet", "telnet", "203.0.113.7", 41000, t0)
	if len(s.ID()) != 12 {
		t.Fatalf("id %q", s.ID())
	}
	s.Add(Event{Kind: Login, User: "root", Pass: "root"})
	s.Count(42)
	s.Close(t0.Add(3 * time.Second))
	c := s.Snapshot()
	if len(c.Events) != 3 || c.Events[0].Kind != Connect || c.Events[2].Kind != Disconnect || c.Bytes != 42 || c.Duration() != 3*time.Second {
		t.Fatalf("%+v", c)
	}
	if _, err := json.Marshal(c); err != nil {
		t.Fatal(err)
	}
}

func TestBounded(t *testing.T) {
	s := New("x", "x", "192.0.2.1", 1, time.Now())
	for range MaxEvents {
		s.Add(Event{Kind: Command, Text: "ls"})
	}
	if s.Add(Event{Kind: Command}) {
		t.Fatal("a full session must refuse more events")
	}
}

func TestSnapshotIsACopy(t *testing.T) {
	s := New("x", "x", "192.0.2.1", 1, time.Now())
	s.SetVerdict(Verdict{Tags: []string{"a"}})
	c := s.Snapshot()
	c.Verdict.Tags[0] = "b"
	c.Events[0].Text = "changed"
	again := s.Snapshot()
	if again.Verdict.Tags[0] != "a" || again.Events[0].Text != "" {
		t.Fatal("snapshot shares memory with the session")
	}
	if a, b := NewID(), NewID(); a == b {
		t.Fatal("ids repeat")
	}
}
