# URL Lens

Edge WHATWG URL parser, canonicalizer, query parameter decoder, and SSRF security auditor running on Cloudflare Workers with zero external dependencies.

## Endpoints

- `GET /` — Interactive dark/light responsive web utility.
- `GET /health` — Health check returning `{"ok":true}`.
- `POST /api/inspect` — Parses `{ "url": "...", "base": "..." }` and returns normalized WHATWG components, decoded query parameters, duplicate key detection, and SSRF/security findings.