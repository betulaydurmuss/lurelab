package attack

import (
	"slices"
	"testing"
)

func TestLookupAndURL(t *testing.T) {
	tech, ok := Lookup("T1059.004")
	if !ok || tech.Tactic != Execution || tech.URL() != "https://attack.mitre.org/techniques/T1059/004/" {
		t.Fatalf("%+v %v", tech, ok)
	}
	if _, ok := Lookup("T0000"); ok {
		t.Fatal("unknown id resolved")
	}
}

func TestTacticsCoverCatalog(t *testing.T) {
	for _, tech := range All() {
		if !slices.Contains(Tactics, tech.Tactic) {
			t.Errorf("%s: tactic %q not listed", tech.ID, tech.Tactic)
		}
	}
}
