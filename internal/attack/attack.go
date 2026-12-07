// Package attack holds the MITRE ATT&CK techniques a honeypot session can
// show an attacker using.
package attack

import "strings"

// Tactic names, in matrix order.
const (
	Reconnaissance   = "Reconnaissance"
	InitialAccess    = "Initial Access"
	Execution        = "Execution"
	Persistence      = "Persistence"
	CredentialAccess = "Credential Access" //nolint:gosec // tactic name, not a credential
	Discovery        = "Discovery"
	CommandControl   = "Command and Control"
	Impact           = "Impact"
)

// Tactics lists every tactic the catalog uses, in matrix order.
var Tactics = []string{Reconnaissance, InitialAccess, Execution, Persistence, CredentialAccess, Discovery, CommandControl, Impact}

// Technique is one ATT&CK technique or sub-technique.
type Technique struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
}

// URL links to the technique page on attack.mitre.org.
func (t Technique) URL() string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(t.ID, ".", "/") + "/"
}

var catalog = []Technique{
	{"T1595.002", "Active Scanning: Vulnerability Scanning", Reconnaissance},
	{"T1595.003", "Active Scanning: Wordlist Scanning", Reconnaissance},
	{"T1190", "Exploit Public-Facing Application", InitialAccess},
	{"T1078", "Valid Accounts", InitialAccess},
	{"T1059.004", "Command and Scripting Interpreter: Unix Shell", Execution},
	{"T1053.003", "Scheduled Task/Job: Cron", Persistence},
	{"T1098.004", "Account Manipulation: SSH Authorized Keys", Persistence},
	{"T1110.001", "Brute Force: Password Guessing", CredentialAccess},
	{"T1082", "System Information Discovery", Discovery},
	{"T1105", "Ingress Tool Transfer", CommandControl},
	{"T1496", "Resource Hijacking", Impact},
}

// All returns the catalog in matrix order.
func All() []Technique {
	out := make([]Technique, len(catalog))
	copy(out, catalog)
	return out
}

// Lookup returns the technique with the given ID.
func Lookup(id string) (Technique, bool) {
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}
