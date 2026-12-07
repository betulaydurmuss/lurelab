# Architecture

```mermaid
flowchart LR
  V[visitor] --> T[trap: telnet, ssh, http, redis, ftp]
  P[PROXY v1 header] -.-> T
  T --> S[session: events]
  S --> C[classify: tags, severity, techniques]
  C --> S
  T --> ST[store: live + finished]
  ST --> L[sessions.jsonl]
  ST --> R[report: tallies, specimens, catches]
  R --> CLI[report: table / json / markdown]
  ST --> SRV[server: API + SSE]
  SRV --> UI[field-journal panel]
  D[demo: scripted visitors on loopback] --> T
```

## Packages

| Package | Role |
|---|---|
| `internal/trap` | Listeners and protocol handlers. Each connection gets a deadline, an idle timeout and a byte budget; input is reduced to printable text. |
| `internal/proxyproto` | PROXY protocol v1 parsing, peeked so connections without a header lose nothing. |
| `internal/session` | A session's events and verdict; `Record` is the plain copy the rest of the program reads. |
| `internal/classify` | Patterns over commands, requests and client strings, plus login counting. The gravest match sets the severity. |
| `internal/attack` | The ATT&CK techniques the patterns name. |
| `internal/store` | Live sessions, a bounded window of finished ones, the JSON-lines log and the event fan-out. |
| `internal/report` | Tallies for the panel and the `report` command: credentials, commands, paths, client strings, sources, payload URLs and uploads. |
| `internal/server` | JSON API, event stream, token guard, security headers and the embedded UI. |
| `internal/demo` | Fifteen scripted visitors and a backdated history. |

## What each trap does

| Trap | Behaviour |
|---|---|
| telnet | Login prompt; refuses twice, then (or for a default pair) opens a shell of canned replies. |
| ssh | OpenSSH banner; records the client's version string, drops the binary handshake. |
| http | Apache-like server with a login form and a WordPress-like page; records method, path, agent, headers and up to 8 KB of body. |
| redis | Enough RESP for PING, INFO, CONFIG, SET/GET, SLAVEOF and MODULE; replies "OK" to the moves of the classic cron-write attack. |
| ftp | vsFTPd greeting, anonymous login, STOR recorded without a data channel. |

## The panel

The panel is laid out as a field journal: a table of contents for navigation,
ledger tables, rubber-stamp verdicts and hatched ink charts. The web view
gives each trap a sector of an SVG spider web; sessions hang on its threads
by recency, and a spider walks out to each new arrival. Transcripts are set
on lined paper with the classifier's notes in the margin.
