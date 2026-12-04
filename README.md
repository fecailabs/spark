# spark

A fast, dependency-free reflected cross-site scripting scanner. spark injects unique
markers into every query and body parameter, confirms reflection, classifies the exact
sink context, measures which special characters survive the application's filtering, and
then fires context-aware payloads verified by raw reflection in the response.

## Features

- Per-parameter marker injection with reflection confirmation, so a parameter is only
  tested further when its value reaches the response.
- Context classification for HTML text, double- and single-quoted attributes, unquoted
  attributes, URL attributes, inline script, inline style and HTML comments, applied to
  every reflection of the marker rather than only the first.
- Content-Type aware handling of HTML, JavaScript and JSON responses, so reflections in
  non-rendered JSON do not produce false positives and JavaScript responses are tested as
  script.
- Response-header reflection reporting for `Location`, `Set-Cookie`, `Refresh` and `Link`.
- Special-character survival probing that reports whether `< > ' " = `` ` `` /` reach the
  response unencoded.
- Context-aware verifier payloads confirmed by exact raw reflection, with a lower
  confidence result reported when break-out characters survive but execution is not
  proven.
- Blind payload injection pointing at an out-of-band host.
- Query-string and `application/x-www-form-urlencoded` body parameters.
- Custom payload files, repeatable headers, cookies, method override, proxy, insecure
  TLS, per-worker delay and concurrency control.
- Human-readable and JSON output.
- A single static binary with no third-party dependencies.

## Install

```bash
go install github.com/fecailabs/spark@latest
```

Or build from source:

```bash
git clone https://github.com/fecailabs/spark
cd spark
go build -o spark .
```

## Usage

```bash
spark "https://target.example/search?q=test&lang=en"
```

Read targets from standard input:

```bash
cat urls.txt | spark
```

Test body parameters:

```bash
spark -d "name=test&comment=hi" "https://target.example/post"
```

Restrict to specific parameters and emit JSON:

```bash
spark -p q,comment -json "https://target.example/search?q=test&comment=hi"
```

### Options

| Flag | Description |
| --- | --- |
| `-d` | Request body; enables POST parameter testing |
| `-X` | HTTP method override |
| `-H` | Custom header, repeatable |
| `-b` | Cookie header |
| `-p` | Comma-separated parameters to test (default: all) |
| `-w` | Custom payload file |
| `-blind` | Append a blind payload pointing at this host |
| `-c` | Concurrent requests (default 30) |
| `-t` | Per-request timeout in seconds (default 10) |
| `-delay` | Milliseconds between requests per worker |
| `-k` | Skip TLS certificate verification |
| `-proxy` | HTTP or SOCKS proxy URL |
| `-a` | User-Agent |
| `-json` | Write results as JSON |
| `-o` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## Output

Each finding reports the URL, the vulnerable parameter and where it lives, the detected
sink context, the payload, and the unfiltered characters observed. A `high` confidence
finding means a verifier payload was reflected intact; `medium` means break-out
characters survived but execution was not confirmed.

## Scope

spark is for authorised security testing and research. Only test applications you own or
are explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
