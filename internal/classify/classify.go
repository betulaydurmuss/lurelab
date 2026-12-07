// Package classify reads a finished session and names what the visitor
// was after: guessing passwords, scanning for files, dropping a payload,
// planting persistence, mining.
package classify

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/betulaydurmuss/lurelab/internal/session"
)

// Severities lists the levels, worst last.
var Severities = []string{"info", "low", "medium", "high", "critical"}

func rank(s string) int {
	for i, v := range Severities {
		if v == s {
			return i
		}
	}
	return -1
}

// Rule matches one event.
type Rule struct {
	Tag       string `json:"tag"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Technique string `json:"technique,omitempty"`
	Describe  string `json:"describe"`
	kinds     []session.Kind
	re        *regexp.Regexp
}

func rule(tag, title, sev, tech, describe string, kinds []session.Kind, pattern string) Rule {
	return Rule{Tag: tag, Title: title, Severity: sev, Technique: tech, Describe: describe, kinds: kinds, re: regexp.MustCompile(pattern)}
}

var (
	cmd = []session.Kind{session.Command}
	req = []session.Kind{session.Request}
	cli = []session.Kind{session.ClientInfo}
	up  = []session.Kind{session.Upload}
)

// Rules are matched against each event's text, path or agent.
var Rules = []Rule{
	rule("cryptominer", "Coin miner", "critical", "T1496", "Mentions a miner binary or a mining pool.", cmd, `(?i)xmrig|minerd|stratum\+tcp|cryptonight|--donate-level`),
	rule("redis-cron", "Redis rewrite to cron or SSH keys", "critical", "T1053.003", "Points Redis' dump file at a cron or .ssh directory to get code run.", cmd, `(?i)config\s+set\s+(dir|dbfilename)\s+\S*(cron|\.ssh|authorized_keys|/etc)`),
	rule("redis-replica", "Rogue Redis replication", "critical", "T1190", "Makes the instance replicate from the attacker to load a malicious module.", cmd, `(?i)^(slaveof|replicaof)\s+\S+\s+\d+|module\s+load`),
	rule("log4shell", "JNDI lookup injection", "critical", "T1190", "Carries a ${jndi:...} string aimed at Log4j.", append(append([]session.Kind{}, req...), cmd...), `(?i)\$\{jndi:`),
	rule("dropper", "Payload download", "high", "T1105", "Fetches a file from elsewhere to run it.", cmd, `(?i)\b(wget|curl|tftp|busybox\s+wget)\b.*\b(https?|tftp|ftp)://|\b(wget|curl)\s+-?\S*\s*\d{1,3}(\.\d{1,3}){3}`),
	rule("execution", "Runs a dropped file", "high", "T1059.004", "Makes something executable and starts it.", cmd, `(?i)chmod\s+(\+x|7\d\d)|\bsh\s+\S+\.sh\b|^\./\S+|\|\s*(ba)?sh\b`),
	rule("ssh-key", "Plants an SSH key", "high", "T1098.004", "Writes to authorized_keys.", cmd, `(?i)authorized_keys`),
	rule("cron", "Edits cron", "high", "T1053.003", "Installs a scheduled job.", cmd, `(?i)\bcrontab\b|/etc/cron|/var/spool/cron`),
	rule("upload", "Uploads a file", "high", "T1105", "Stores a file on the trap.", up, `.`),
	rule("traversal", "Path traversal", "high", "T1190", "Climbs out of the web root.", req, `(?i)\.\./|%2e%2e|\.\.%2f`),
	rule("injection", "Command injection", "high", "T1190", "Smuggles a shell command into a request.", req, `(?i)[;|`+"`"+`]\s*(wget|curl|id|cat|sh)\b|\$\((wget|curl|id|cat)`),
	rule("secret-hunt", "Hunts for secrets", "medium", "T1595.003", "Requests files that hold credentials.", req, `(?i)/\.env\b|/\.git/|/\.aws/|/wp-config\.php|/config\.json|/\.ssh/`),
	rule("cms-probe", "Probes for admin panels", "low", "T1595.002", "Requests well-known admin or exploit paths.", req, `(?i)/wp-(login|admin)|/phpmyadmin|/xmlrpc\.php|/cgi-bin/|/actuator|/solr/|/HNAP1|/boaform`),
	rule("recon", "Fingerprints the host", "low", "T1082", "Asks what the machine is.", cmd, `(?i)\b(uname|whoami|id|nproc|lscpu|free\s+-m)\b|/proc/cpuinfo|^info\b|^keys\s`),
	rule("scanner", "Known scanning tool", "low", "T1595.002", "Identifies itself as a scanner or bot library.", append(append([]session.Kind{}, req...), cli...), `(?i)zgrab|masscan|nmap|nuclei|sqlmap|nikto|libssh|paramiko|go-http-client|python-requests`),
}

// Classify derives a verdict from a session's events.
func Classify(r session.Record) session.Verdict {
	v := session.Verdict{Severity: "info", Tags: []string{}, Techniques: []string{}, Notes: []string{}}
	add := func(sev, tag, tech, note string) {
		if rank(sev) > rank(v.Severity) {
			v.Severity = sev
		}
		if !contains(v.Tags, tag) {
			v.Tags = append(v.Tags, tag)
		}
		if tech != "" && !contains(v.Techniques, tech) {
			v.Techniques = append(v.Techniques, tech)
		}
		if note != "" && len(v.Notes) < 12 {
			v.Notes = append(v.Notes, note)
		}
	}

	logins, okLogins := 0, 0
	for _, e := range r.Events {
		if e.Kind == session.Login {
			logins++
			if e.OK {
				okLogins++
			}
		}
		for _, rl := range Rules {
			if !containsKind(rl.kinds, e.Kind) {
				continue
			}
			for _, text := range []string{e.Text, e.Path, e.Agent} {
				if text != "" && rl.re.MatchString(text) {
					add(rl.Severity, rl.Tag, rl.Technique, fmt.Sprintf("%s: %s", rl.Title, clip(text, 80)))
					break
				}
			}
		}
	}
	switch {
	case logins >= 3:
		add("medium", "brute-force", "T1110.001", fmt.Sprintf("%d login attempts", logins))
	case logins > 0:
		add("low", "login", "T1110.001", fmt.Sprintf("%d login attempt(s)", logins))
	}
	if okLogins > 0 {
		add("medium", "foothold", "T1078", "got a (fake) shell after logging in")
	}
	sort.Strings(v.Tags)
	sort.Strings(v.Techniques)
	return v
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func containsKind(ks []session.Kind, k session.Kind) bool {
	for _, v := range ks {
		if v == k {
			return true
		}
	}
	return false
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n-1] + "…"
	}
	return s
}
