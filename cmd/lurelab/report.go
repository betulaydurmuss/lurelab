package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/betulaydurmuss/lurelab/internal/classify"
	"github.com/betulaydurmuss/lurelab/internal/report"
	"github.com/betulaydurmuss/lurelab/internal/store"
	"github.com/betulaydurmuss/lurelab/internal/trap"
)

func init() {
	register(command{"report", "summarise a session log", runReport})
	register(command{"traps", "list the services a trap can speak", listTraps})
}

func runReport(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("report", stderr, "<sessions.jsonl>")
	format := fs.String("format", "table", "output format: "+strings.Join(report.Formats, ", "))
	reclassify := fs.Bool("reclassify", false, "grade sessions again with the current rules")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errUsage
	}
	recs, err := store.Load(fs.Arg(0))
	if err != nil {
		return err
	}
	if *reclassify {
		for i := range recs {
			recs[i].Verdict = classify.Classify(recs[i])
		}
	}
	return report.Render(stdout, *format, report.Build(recs, 0))
}

func listTraps(_ []string, stdout, _ io.Writer) error {
	for _, s := range trap.Services() {
		if _, err := fmt.Fprintln(stdout, s); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(stdout, "\ndefault: %s\n", DefaultTraps)
	return err
}
