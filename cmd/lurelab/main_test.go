package main

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/lurelab/internal/demo"
	"github.com/betulaydurmuss/lurelab/internal/store"
	"github.com/betulaydurmuss/lurelab/internal/trap"
)

func TestReportFromLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.jsonl")
	st, err := store.New(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	set, err := trap.Start(ctx, demo.Traps(), demo.Options(), st.Sink)
	if err != nil {
		t.Fatal(err)
	}
	sim := demo.New(set.Addrs(), 1)
	for range 25 {
		_ = sim.Visit(context.Background())
	}
	time.Sleep(200 * time.Millisecond)
	cancel()
	set.Close()
	_ = st.Close()

	var out, errb bytes.Buffer
	if code := run([]string{"report", "-reclassify", path}, &out, &errb); code != 0 {
		t.Fatalf("report %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "sessions from") || !strings.Contains(out.String(), "TAGS") {
		t.Fatalf("report:\n%s", out.String())
	}
	out.Reset()
	if code := run([]string{"report", "-format", "markdown", path}, &out, &errb); code != 0 || !strings.Contains(out.String(), "# lurelab report") {
		t.Fatal("markdown")
	}
}

func TestServeRefusesRemote(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"serve", "-traps", "telnet@0.0.0.0:2323"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "allow-remote") {
		t.Fatalf("%d %s", code, errb.String())
	}
	if code := run([]string{"serve", "-addr", "0.0.0.0:8744"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "listen-any") {
		t.Fatalf("%d %s", code, errb.String())
	}
	if code := run([]string{"serve", "-traps", "gopher@127.0.0.1:70"}, &out, &errb); code != 1 {
		t.Fatal("unknown service accepted")
	}
}

func TestUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 || !strings.Contains(errb.String(), "loopback") {
		t.Fatal("usage")
	}
	if code := run([]string{"traps"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "redis") {
		t.Fatal("traps")
	}
	if code := run([]string{"report"}, &out, &errb); code != 2 {
		t.Fatal("report without file")
	}
}
