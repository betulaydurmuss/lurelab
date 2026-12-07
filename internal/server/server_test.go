package server

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/lurelab/internal/demo"
	"github.com/betulaydurmuss/lurelab/internal/store"
	"github.com/betulaydurmuss/lurelab/internal/trap"
)

func setup(t *testing.T, token string) (*httptest.Server, *store.Store, *demo.Sim) {
	t.Helper()
	st, _ := store.New("")
	if err := demo.History(context.Background(), st, 30, 24*time.Hour, 3); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	set, err := trap.Start(ctx, demo.Traps(), demo.Options(), st.Sink)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); set.Close() })
	ts := httptest.NewServer(New(Options{Store: st, Token: token, Heartbeat: 20 * time.Millisecond, Meta: Meta{Version: "test", Traps: demo.Traps()}}))
	t.Cleanup(ts.Close)
	return ts, st, demo.New(set.Addrs(), 9)
}

func get(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	if v != nil && res.StatusCode == http.StatusOK {
		if err := json.NewDecoder(res.Body).Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	return res
}

func TestAPI(t *testing.T) {
	ts, _, _ := setup(t, "")
	var sum struct {
		Sessions int `json:"sessions"`
		Sources  int `json:"sources"`
	}
	res := get(t, ts.URL+"/api/summary", &sum)
	if res.StatusCode != 200 || sum.Sessions < 25 || sum.Sources == 0 {
		t.Fatalf("summary %+v", sum)
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatal("csp")
	}
	var lines []Line
	get(t, ts.URL+"/api/sessions?limit=5", &lines)
	if len(lines) != 5 || lines[0].Start.Before(lines[4].Start) {
		t.Fatalf("lines %+v", lines)
	}
	var tel []Line
	get(t, ts.URL+"/api/sessions?service=telnet", &tel)
	for _, l := range tel {
		if l.Service != "telnet" {
			t.Fatal("service filter")
		}
	}
	var one struct {
		ID         string `json:"id"`
		Events     []any  `json:"events"`
		Techniques []any  `json:"techniques"`
	}
	get(t, ts.URL+"/api/sessions/"+lines[0].ID, &one)
	if one.ID != lines[0].ID || len(one.Events) < 2 {
		t.Fatalf("session %+v", one)
	}
	if res := get(t, ts.URL+"/api/sessions/nope", nil); res.StatusCode != 404 {
		t.Fatal("missing session")
	}
	var rules struct {
		Rules []any `json:"rules"`
	}
	get(t, ts.URL+"/api/rules", &rules)
	if len(rules.Rules) == 0 {
		t.Fatal("rules")
	}
	for _, p := range []string{"/", "/app.js", "/viz.js", "/styles.css", "/favicon.svg"} {
		if res := get(t, ts.URL+p, nil); res.StatusCode != 200 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}

func TestTokenGuard(t *testing.T) {
	ts, _, _ := setup(t, "s3cret")
	if res := get(t, ts.URL+"/api/summary", nil); res.StatusCode != 401 {
		t.Fatal("no token")
	}
	if res := get(t, ts.URL+"/api/summary?token=s3cret", nil); res.StatusCode != 200 {
		t.Fatal("query token")
	}
	if res := get(t, ts.URL+"/healthz", nil); res.StatusCode != 200 {
		t.Fatal("healthz")
	}
}

func TestStream(t *testing.T) {
	ts, _, sim := setup(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/stream", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	sc := bufio.NewScanner(res.Body)
	want := []string{"event: hello", "event: visit-start", "event: visit-end"}
	for sc.Scan() && len(want) > 0 {
		if sc.Text() == want[0] {
			if want[0] == "event: hello" {
				go func() { _ = sim.Visit(context.Background()) }()
			}
			want = want[1:]
		}
	}
	if len(want) > 0 {
		t.Fatalf("missing %v", want)
	}
}
