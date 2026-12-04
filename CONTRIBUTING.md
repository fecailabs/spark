# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

`gofmt -l .` must print nothing and `go vet ./...` must pass before a pull request.

## Structure

- `internal/cli` parses flags, standard input and targets.
- `internal/httpx` is the HTTP client with proxy, header and redirect control.
- `internal/payload` builds markers, probes and context-aware payloads.
- `internal/detect` classifies reflection context and measures character survival.
- `internal/scan` drives per-parameter injection across query and body values.
- `internal/output` renders human-readable and JSON findings.

Add a reflection context in `internal/detect`, extend the matching payload set in
`internal/payload`, and cover it with a test.

## Scope

spark is for authorised security testing and research. Only test applications you own or
are explicitly permitted to assess.
