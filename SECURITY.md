# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/lurelab/security/advisories/new)
rather than a public issue. A way to make a trap execute, fetch or write
anything a visitor sends is in scope and especially welcome.

## What the traps will never do

- Run a command. The telnet shell is a table of canned answers.
- Fetch a URL. `wget` and `curl` always "fail to resolve".
- Write a file. Redis acknowledges `CONFIG SET` and `SAVE` but touches no
  disk; FTP records `STOR` but never opens a data channel.
- Talk to anyone but the visitor. lurelab makes no outbound connections.

## Exposure

- Traps listen on loopback unless `-allow-remote` is given. Exposing them
  attracts real attackers: do it on an isolated, disposable host you control,
  never on a machine that holds anything you care about.
- Each session is capped at three minutes, thirty seconds of silence and
  64 KB of input, and records at most 500 events.
- `-proxy-protocol` trusts the first line of every connection to name the
  visitor. Enable it only behind a balancer that always sends that line,
  or anyone can choose the address they are logged under.

## The panel

- `serve` binds the panel to loopback unless `-listen-any` is given; set
  `-token` (or `LURELAB_TOKEN`) when you expose it. The token is compared in
  constant time.
- Everything a visitor sends is untrusted. It is reduced to printable text
  on capture and escaped before rendering, under a strict
  Content-Security-Policy with no inline script or style.
