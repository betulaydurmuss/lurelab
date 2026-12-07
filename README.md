<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" alt="lurelab" width="400">
  </picture>
</p>

<p align="center">Low-interaction honeypots for telnet, SSH, HTTP, Redis and FTP, with a panel that keeps a field journal of every visitor.</p>

<p align="center">
  <a href="https://github.com/betulaydurmuss/lurelab/actions/workflows/ci.yml"><img src="https://github.com/betulaydurmuss/lurelab/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/betulaydurmuss/lurelab/actions/workflows/codeql.yml"><img src="https://github.com/betulaydurmuss/lurelab/actions/workflows/codeql.yml/badge.svg" alt="codeql"></a>
  <img src="https://img.shields.io/badge/go-1.25-00ADD8" alt="Go 1.25">
  <img src="https://img.shields.io/badge/dependencies-none-a4402a" alt="no dependencies">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT"></a>
</p>

![Today's catch](docs/screenshots/catch.png)

## What it does

lurelab opens fake services and writes down everything that knocks:

| Trap | What it pretends to be | What it records |
|---|---|---|
| telnet | Ubuntu login, then a shell of canned replies | usernames, passwords, every command |
| ssh | an OpenSSH banner | the client's version string |
| http | Apache with a login form and a WordPress-like page | method, path, user agent, headers, body |
| redis | Redis 5 with no password | every command, including the cron-write attack |
| ftp | vsFTPd with anonymous login | logins, commands, attempted uploads |

When a visitor leaves, the session is read for intent: a payload download
followed by `chmod +x`, a coin miner, a Redis dump file aimed at a cron
directory, rogue replication, a hunt for `/.env`, a `${jndi:` string, path
traversal, command injection, password guessing. Each pattern carries a tag,
a severity and a MITRE ATT&CK technique. URLs the visitors tried to fetch and
files they tried to upload are kept as specimens.

**Nothing a visitor sends is executed, fetched or written.** The shell is a
table of answers, `wget` always fails, Redis touches no disk, FTP never opens
a data channel, and lurelab makes no outbound connections.

It is a single static binary built only on the Go standard library.

## Safety

- Traps listen on **loopback only** unless `-allow-remote` is given. Real
  exposure belongs on an isolated, disposable host you control.
- Every session is capped at 3 minutes, 30 seconds of silence and 64 KB.
- `-proxy-protocol` reads a PROXY v1 header so a trap behind HAProxy or a
  cloud balancer logs the real visitor. Only enable it behind a balancer that
  always sends one.
- The demo's visitors are scripts in the same process, connecting over
  loopback and announcing RFC 5737 documentation addresses through PROXY
  headers. Payload URLs point at documentation addresses and example domains.

## Architecture

```mermaid
flowchart LR
  V[visitor] --> T[traps]
  T --> C[classify]
  T --> ST[store]
  ST --> L[sessions.jsonl]
  ST --> R[report]
  ST --> SRV[server: API + SSE]
  SRV --> UI[field-journal panel]
```

More in [docs/architecture.md](docs/architecture.md).

## The panel

The panel is a field journal rather than a dashboard: a table of contents
instead of a sidebar of icons, ledger tables, rubber-stamp verdicts, ink and
hatching instead of gradients.

**The web.** Each trap owns a sector of a spider web. Visitors hang on its
threads as cocoons coloured by their gravest act, the freshest nearest the hub.
When someone new is caught, their thread shakes and the spider walks out to
them.

![The web](docs/screenshots/web.png)

**Transcripts** are set on lined paper, one line per thing the visitor did,
with the classifier's notes written in the margin.

![Transcript](docs/screenshots/transcript.png)

| Visitors' book | Specimens |
|---|---|
| ![Visitors' book](docs/screenshots/book.png) | ![Specimens](docs/screenshots/specimens.png) |
| **Keys tried at the door** | **Who came** |
| ![Credentials](docs/screenshots/credentials.png) | ![Visitors](docs/screenshots/visitors.png) |
| **Techniques observed** | **Notes on method** |
| ![Techniques](docs/screenshots/techniques.png) | ![Notes](docs/screenshots/notes.png) |

## Install

```bash
go install github.com/betulaydurmuss/lurelab/cmd/lurelab@latest
```

Or download a binary from [Releases](https://github.com/betulaydurmuss/lurelab/releases),
or run the demo container:

```bash
docker compose -f deploy/docker-compose.yml up --build   # http://127.0.0.1:8744/?token=change-me
```

## Usage

```bash
lurelab serve -demo                                  # scripted visitors, panel on 127.0.0.1:8744
lurelab serve -log sessions.jsonl                    # default traps on loopback high ports
lurelab serve -traps telnet@127.0.0.1:2323,web=http@127.0.0.1:8080 -log sessions.jsonl
lurelab report sessions.jsonl                        # summarise a log
lurelab report -format markdown -reclassify sessions.jsonl
lurelab traps                                        # services a trap can speak

# On an isolated host, behind a balancer that sends PROXY headers:
lurelab serve -allow-remote -proxy-protocol -traps telnet@0.0.0.0:2323 -log sessions.jsonl -token "$LURELAB_TOKEN"
```

```text
$ lurelab report testdata/sessions.jsonl
lurelab: 52 sessions from 44 sources, 30 logins, 61 commands, 44 requests
critical 9  high 15  medium 10  low 10  info 8

TAGS         COUNT
login        19
foothold     18
recon        9
upload       8
cms-probe    7
dropper      6
...
CREDENTIAL PAIRS               COUNT
anonymous / guest@example.com  8
pi / raspberry                 3
admin / admin                  2
...
```

The log behind that report is [testdata/sessions.jsonl](testdata/sessions.jsonl).

## Panel security

`serve` binds the panel to loopback unless `-listen-any` is passed; set
`-token` (or `LURELAB_TOKEN`) when you do. Everything visitors send is
treated as hostile text and escaped before display under a strict
Content-Security-Policy. See [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE), Copyright (c) 2026 Betülay Durmuş
