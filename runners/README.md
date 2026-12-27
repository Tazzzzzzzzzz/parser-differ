# Runners

Each folder wraps the JWT libraries of one language. A runner reads one JSON object on stdin:

```json
{"secret": "...", "alg": "HS256", "cases": [{"id": "dup-sub", "token": "eyJ..."}]}
```

and writes one JSON list on stdout, with an entry per parser and mode:

```json
[{"parser": "pyjwt", "mode": "verify", "lang": "python", "version": "2.15.1",
  "results": {"dup-sub": {"ok": true, "claims": "{\"sub\": \"admin\"}"}}}]
```

- `verify` checks the signature with the algorithm pinned, the way each library's docs show.
- `decode` reads the claims without checking anything, as gateways and log tools often do.
- `claims` is a string holding the claims as that language would re-encode them.
- A rejected token is `{"ok": false, "error": "..."}`.
- `"checks_time": false` marks a library that leaves `exp` and `nbf` to the application.
- `"typed": true` marks a parser that reads claims into a struct and drops the rest.

To add a library, add it to the runner for its language. To add a language, add a folder and an
entry in `RUNNERS` in `parserdiffer/harness.py`.
