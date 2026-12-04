# Changelog

## 0.3.1

- Fixed a false positive where a payload whose break-out quote was backslash-escaped in the
  response (for example `\';alert()//` in a JavaScript string) was still reported as high,
  because the raw-reflection check used a plain substring match. High confidence now
  requires the payload to appear unescaped, and character-survival analysis ignores
  backslash-escaped characters.

## 0.3.0

- Injection points extended to JSON request-body string leaves, URL path segments and
  reflectable request headers (Referer, User-Agent, X-Forwarded-For/Host).
- Added programmatically generated payload mutations (case variation, slash separators and
  a diverse set of event handlers) to get past simple reflective filters and WAFs.

## 0.2.0

- Content-Type aware analysis: HTML, JavaScript and JSON responses are handled
  distinctly, suppressing false positives on non-rendered JSON and routing JavaScript
  responses to script-context payloads.
- Every reflection of a marker is classified, not only the first, so a parameter landing
  in multiple sinks is tested in each distinct context.
- Confidence is downgraded when a confirmed payload reflects into an inert raw-text
  element such as `textarea`, `title`, `noscript` or `xmp`.
- Response-header reflection is reported for `Location`, `Set-Cookie`, `Refresh` and
  `Link`.
- Custom payloads supplied with `-w` now augment the context-aware set instead of
  replacing it.

## 0.1.0

Initial release.

- Reflected cross-site scripting detection across query and body parameters.
- Unique per-parameter markers with reflection confirmation.
- Context classification for HTML, attribute, script, style, URL and comment sinks.
- Special-character survival probing to measure filtering and encoding.
- Context-aware verifier payloads with raw-reflection confirmation.
- Blind payload injection for out-of-band collaborators.
- Custom payload files, repeatable headers, cookies, proxy and method override.
- Concurrent scanning with per-worker delay and timeout control.
- Human-readable and JSON output.
