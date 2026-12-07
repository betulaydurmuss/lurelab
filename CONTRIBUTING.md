# Contributing

1. Use Go 1.25 and only the standard library.
2. Run `make test lint` before opening a pull request.
3. Every package under `internal/` keeps its tests next to it.
4. A new trap needs a handler in `internal/trap/services.go`, a test that
   drives it over a real loopback connection, and a demo script in
   `internal/demo` so the panel shows it.
5. A new classification pattern needs a row in `classify.Rules` with a
   technique from `internal/attack` and a case in `classify_test.go`.
6. Traps must stay inert: no command execution, no outbound connections,
   no files written from visitor input.
7. Demo payloads use RFC 5737 addresses and RFC 2606 example domains, and
   contain no working malicious content.
8. Commit messages follow Conventional Commits (`feat(trap): ...`).
