// Package report tallies sessions for the panel and renders them as a
// table, JSON or Markdown.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/lurelab/internal/attack"
	"github.com/betulaydurmuss/lurelab/internal/session"
)

// Count is a value with a tally.
type Count struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// Source summarises one visitor address.
type Source struct {
	Addr     string    `json:"addr"`
	Sessions int       `json:"sessions"`
	Services []string  `json:"services"`
	Tags     []string  `json:"tags"`
	Worst    string    `json:"worst"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
}

// Specimen is a payload a visitor tried to fetch or upload.
type Specimen struct {
	What    string    `json:"what"`
	Kind    string    `json:"kind"` // url or upload
	Session string    `json:"session"`
	Source  string    `json:"source"`
	At      time.Time `json:"at"`
}

// Catch is a session placed on the web view.
type Catch struct {
	ID       string    `json:"id"`
	Source   string    `json:"source"`
	Service  string    `json:"service"`
	Severity string    `json:"severity"`
	Tags     []string  `json:"tags"`
	At       time.Time `json:"at"`
}

// TechniqueHit counts sessions per technique.
type TechniqueHit struct {
	attack.Technique
	Count int `json:"count"`
}

// Summary is everything the overview needs.
type Summary struct {
	Sessions   int            `json:"sessions"`
	Live       int            `json:"live"`
	Sources    int            `json:"sources"`
	Logins     int            `json:"logins"`
	Commands   int            `json:"commands"`
	Requests   int            `json:"requests"`
	From       time.Time      `json:"from"`
	To         time.Time      `json:"to"`
	BySeverity map[string]int `json:"by_severity"`
	ByService  []Count        `json:"by_service"`
	ByTag      []Count        `json:"by_tag"`
	Hours      [24]int        `json:"hours"`
	Users      []Count        `json:"users"`
	Passwords  []Count        `json:"passwords"`
	Pairs      []Count        `json:"pairs"`
	Cmds       []Count        `json:"cmds"`
	Paths      []Count        `json:"paths"`
	Agents     []Count        `json:"agents"`
	Clients    []Count        `json:"clients"`
	TopSources []Source       `json:"top_sources"`
	Specimens  []Specimen     `json:"specimens"`
	Catches    []Catch        `json:"catches"`
	Techniques []TechniqueHit `json:"techniques"`
}

var reURL = regexp.MustCompile(`(?i)\b(?:https?|ftp|tftp)://[^\s'";|&<>]+`)

var sevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Build tallies sessions; live is how many are still connected.
func Build(recs []session.Record, live int) Summary {
	s := Summary{Sessions: len(recs), Live: live, BySeverity: map[string]int{}}
	svc, tag, users, pass, pairs, cmds, paths, agents, clients := counter(), counter(), counter(), counter(), counter(), counter(), counter(), counter(), counter()
	srcs := map[string]*Source{}
	techs := map[string]int{}
	for _, r := range recs {
		if s.From.IsZero() || r.Start.Before(s.From) {
			s.From = r.Start
		}
		if r.Start.After(s.To) {
			s.To = r.Start
		}
		sev := r.Verdict.Severity
		if sev == "" {
			sev = "info"
		}
		s.BySeverity[sev]++
		svc.add(r.Service)
		s.Hours[r.Start.Hour()]++
		for _, t := range r.Verdict.Tags {
			tag.add(t)
		}
		for _, t := range r.Verdict.Techniques {
			techs[t]++
		}
		src := srcs[r.Source]
		if src == nil {
			src = &Source{Addr: r.Source, First: r.Start, Worst: "info"}
			srcs[r.Source] = src
		}
		src.Sessions++
		src.Services = addUnique(src.Services, r.Service)
		for _, t := range r.Verdict.Tags {
			src.Tags = addUnique(src.Tags, t)
		}
		if sevRank[sev] > sevRank[src.Worst] {
			src.Worst = sev
		}
		if r.Start.Before(src.First) {
			src.First = r.Start
		}
		if r.Start.After(src.Last) {
			src.Last = r.Start
		}
		for _, e := range r.Events {
			if e.At.IsZero() {
				e.At = r.Start
			}
			switch e.Kind {
			case session.Login:
				s.Logins++
				users.add(e.User)
				pass.add(e.Pass)
				pairs.add(e.User + " / " + e.Pass)
			case session.Command:
				s.Commands++
				cmds.add(e.Text)
				for _, u := range reURL.FindAllString(e.Text, -1) {
					s.Specimens = append(s.Specimens, Specimen{What: u, Kind: "url", Session: r.ID, Source: r.Source, At: e.At})
				}
			case session.Request:
				s.Requests++
				paths.add(e.Method + " " + e.Path)
				if e.Agent != "" {
					agents.add(e.Agent)
				}
			case session.ClientInfo:
				clients.add(e.Text)
			case session.Upload:
				s.Specimens = append(s.Specimens, Specimen{What: e.Text, Kind: "upload", Session: r.ID, Source: r.Source, At: e.At})
			}
		}
	}
	s.Sources = len(srcs)
	s.ByService, s.ByTag = svc.top(10), tag.top(20)
	s.Users, s.Passwords, s.Pairs = users.top(15), pass.top(15), pairs.top(15)
	s.Cmds, s.Paths, s.Agents, s.Clients = cmds.top(25), paths.top(25), agents.top(12), clients.top(12)
	for _, src := range srcs {
		s.TopSources = append(s.TopSources, *src)
	}
	sort.Slice(s.TopSources, func(i, j int) bool {
		a, b := s.TopSources[i], s.TopSources[j]
		if sevRank[a.Worst] != sevRank[b.Worst] {
			return sevRank[a.Worst] > sevRank[b.Worst]
		}
		if a.Sessions != b.Sessions {
			return a.Sessions > b.Sessions
		}
		return a.Addr < b.Addr
	})
	s.TopSources = s.TopSources[:min(len(s.TopSources), 60)]
	sort.SliceStable(s.Specimens, func(i, j int) bool { return s.Specimens[i].At.After(s.Specimens[j].At) })
	s.Specimens = s.Specimens[:min(len(s.Specimens), 100)]
	for i := len(recs) - 1; i >= 0 && len(s.Catches) < 72; i-- {
		r := recs[i]
		sev := r.Verdict.Severity
		if sev == "" {
			sev = "info"
		}
		s.Catches = append(s.Catches, Catch{ID: r.ID, Source: r.Source, Service: r.Service, Severity: sev, Tags: r.Verdict.Tags, At: r.Start})
	}
	for _, t := range attack.All() {
		s.Techniques = append(s.Techniques, TechniqueHit{Technique: t, Count: techs[t.ID]})
	}
	return s
}

type tally map[string]int

func counter() tally { return tally{} }

func (t tally) add(v string) {
	if v = strings.TrimSpace(v); v != "" {
		t[v]++
	}
}

func (t tally) top(n int) []Count {
	out := make([]Count, 0, len(t))
	for k, v := range t {
		out = append(out, Count{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Value < out[j].Value
	})
	return out[:min(len(out), n)]
}

func addUnique(xs []string, x string) []string {
	for _, v := range xs {
		if v == x {
			return xs
		}
	}
	return append(xs, x)
}

// Formats lists the output formats Render accepts.
var Formats = []string{"table", "json", "markdown"}

// Render writes a summary in the named format.
func Render(w io.Writer, format string, s Summary) error {
	switch format {
	case "table", "":
		return table(w, s)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	case "markdown", "md":
		return markdown(w, s)
	default:
		return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
	}
}

func table(w io.Writer, s Summary) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "lurelab: %d sessions from %d sources, %d logins, %d commands, %d requests\n", s.Sessions, s.Sources, s.Logins, s.Commands, s.Requests)
	fmt.Fprintf(tw, "critical %d  high %d  medium %d  low %d  info %d\n\n", s.BySeverity["critical"], s.BySeverity["high"], s.BySeverity["medium"], s.BySeverity["low"], s.BySeverity["info"])
	section := func(title string, cs []Count, n int) {
		if len(cs) == 0 {
			return
		}
		fmt.Fprintf(tw, "%s\tCOUNT\n", strings.ToUpper(title))
		for _, c := range cs[:min(len(cs), n)] {
			fmt.Fprintf(tw, "%s\t%d\n", clip(c.Value, 90), c.Count)
		}
		fmt.Fprintln(tw)
	}
	section("tags", s.ByTag, 10)
	section("credential pairs", s.Pairs, 10)
	section("commands", s.Cmds, 10)
	section("requests", s.Paths, 10)
	if len(s.Specimens) > 0 {
		fmt.Fprintln(tw, "SPECIMEN\tSOURCE")
		for _, sp := range s.Specimens[:min(len(s.Specimens), 10)] {
			fmt.Fprintf(tw, "%s\t%s\n", clip(sp.What, 90), sp.Source)
		}
	}
	return tw.Flush()
}

func markdown(w io.Writer, s Summary) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# lurelab report\n\n%d sessions from %d sources between %s and %s.\n\n", s.Sessions, s.Sources,
		s.From.Format(time.RFC3339), s.To.Format(time.RFC3339))
	list := func(title string, cs []Count) {
		if len(cs) == 0 {
			return
		}
		fmt.Fprintf(&b, "## %s\n\n| Value | Count |\n|---|---:|\n", title)
		for _, c := range cs[:min(len(cs), 15)] {
			fmt.Fprintf(&b, "| `%s` | %d |\n", strings.ReplaceAll(clip(c.Value, 100), "|", `\|`), c.Count)
		}
		b.WriteString("\n")
	}
	list("Tags", s.ByTag)
	list("Credential pairs", s.Pairs)
	list("Commands", s.Cmds)
	list("Requests", s.Paths)
	if len(s.Specimens) > 0 {
		b.WriteString("## Specimens\n\n| Payload | Kind | Source |\n|---|---|---|\n")
		for _, sp := range s.Specimens[:min(len(s.Specimens), 20)] {
			fmt.Fprintf(&b, "| `%s` | %s | %s |\n", strings.ReplaceAll(sp.What, "|", `\|`), sp.Kind, sp.Source)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}
