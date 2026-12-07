package demo

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/lurelab/internal/store"
)

var documentation = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
}

func TestHistory(t *testing.T) {
	st, err := store.New("")
	if err != nil {
		t.Fatal(err)
	}
	if err := History(context.Background(), st, 80, 48*time.Hour, 5); err != nil {
		t.Fatal(err)
	}
	recs := st.All()
	if len(recs) < 70 {
		t.Fatalf("only %d of 80 visits recorded", len(recs))
	}
	tags := map[string]bool{}
	now := time.Now()
	for i, r := range recs {
		a := netip.MustParseAddr(r.Source)
		in := false
		for _, p := range documentation {
			in = in || p.Contains(a)
		}
		if !in {
			t.Fatalf("source %s outside the documentation ranges", a)
		}
		if r.Start.After(now) || r.Start.Before(now.Add(-49*time.Hour)) {
			t.Fatalf("start %v outside the span", r.Start)
		}
		if i > 0 && r.Start.Before(recs[i-1].Start) {
			t.Fatal("history must be in time order")
		}
		for _, tg := range r.Verdict.Tags {
			tags[tg] = true
		}
		for _, e := range r.Events {
			for _, f := range []string{e.Text, e.Path, e.Agent} {
				if strings.Contains(f, "://") && !strings.Contains(f, "example") && !strings.Contains(f, "198.51.100.") &&
					!strings.Contains(f, "203.0.113.") && !strings.Contains(f, "192.0.2.") {
					t.Fatalf("payload outside documentation space: %q", f)
				}
			}
		}
	}
	for _, want := range []string{"dropper", "cryptominer", "redis-cron", "secret-hunt", "brute-force", "scanner"} {
		if !tags[want] {
			t.Errorf("tag %s never seen in 80 visits", want)
		}
	}
}

func TestEveryScriptCompletes(t *testing.T) {
	st, _ := store.New("")
	for i := range scripts {
		sc := scripts[i]
		saved := scripts
		scripts = []script{sc}
		if err := History(context.Background(), st, 1, time.Hour, uint64(i)); err != nil {
			scripts = saved
			t.Fatal(err)
		}
		scripts = saved
	}
	if n := len(st.All()); n != len(scripts) {
		t.Fatalf("%d sessions for %d scripts", n, len(scripts))
	}
}
