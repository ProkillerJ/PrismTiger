# PrismTiger

[English](./README.md) | [简体中文](./README_CN.md)

![License](https://img.shields.io/github/license/ProkillerJ/PrismTiger)

**PrismTiger** is a privacy-hardened fork of [paopaoandlingyia/PrismCat](https://github.com/paopaoandlingyia/PrismCat) with an opt-in, pure-Go regex redaction middleware ported from [yetone/magpie](https://github.com/yetone/magpie).

For base proxy capabilities and upstream documentation, refer to [paopaoandlingyia/PrismCat](https://github.com/paopaoandlingyia/PrismCat).

---

## Features

- **Outbound Privacy Masking**: Intercepts outgoing `application/json`, `application/*+json`, `text/*`, and `gzip`-compressed requests, replacing secrets (API keys, Bearer tokens, private keys, connection-string passwords, etc.), PII (emails, phone numbers, ID/bank card numbers, etc.), and custom terms across JSON string values, JSON object keys, and top-level JSON strings.
- **Unpredictable Per-Request Placeholders**: Generates a random 8-hex nonce per HTTP request (`{{REDACTED_<nonce>_<seq>}}`) inside a strictly request-scoped `Vault` to prevent cross-request leakage and predictable-token echo attacks.
- **Real-Time Response Unmasking (JSON & SSE)**: Uses a sliding-window `StreamUnmasker` to restore placeholders in standard JSON and chunked SSE streams on the fly with proper JSON string escaping.
- **Fail-Closed by Default**: When `PRISMCAT_REDACT_ENABLED=true`, `PRISMCAT_REDACT_FAIL_MODE` defaults to `closed` — oversized bodies (`413`), malformed JSON (`400`), unsupported `Content-Encoding` / `Content-Type` (`415`), and WebSocket upgrades (`403`) are rejected instead of passing plaintext upstream or to SQLite.
- **Full-Pipeline Log & Replay Protection**: Sanitizes sensitive URL query parameters (e.g. `?key=`), request/response headers, `request_overrides` body snapshots, and Playground `/api/replay` requests and responses.
- **Zero Overhead When Disabled**: Disabled by default (`PRISMCAT_REDACT_ENABLED=false`), bypassing directly to the underlying proxy handler.

---

## Differences from Upstream PrismCat

| Area | Upstream PrismCat | PrismTiger |
|---|---|---|
| **Privacy Redaction Engine** | Masks configured sensitive headers in logs only | Adds pure-Go regex engine (`internal/redact`) + HTTP middleware (`internal/redactmw`) with zero extra dependencies in `go.mod` |
| **Upstream & SQLite Exposure** | Stores and forwards full request/response bodies | Masks sensitive values before proxy capture & SQLite persistence; only randomized placeholders reach upstream and logs |
| **Fail-Safe Behavior** | Not applicable | Defaults to `PRISMCAT_REDACT_FAIL_MODE=closed` to block oversized (`>10 MiB`), invalid JSON, or uninspectable payloads (`open` mode available optionally) |
| **Additional Coverage** | — | Covers `gzip` request decompression, `text/*`, JSON keys, query params (`?key=`), response headers, `request_overrides` snapshots, and `/api/replay` |
| **Core Compatibility** | — | Preserves upstream CLI flags (`-data`, `-config`), `PRISMCAT_*` env vars, `data/config.yaml`, SQLite schema, `X-PrismCat-Tag`, and Web UI untouched |

---

## Deployment

### 1. Build & Run from Source

Requires **Go 1.25.7+** and **Node.js** (to build and embed the Web UI):

```bash
git clone https://github.com/ProkillerJ/PrismTiger.git
cd PrismTiger

# Build and embed frontend assets
npm --prefix web ci && npm --prefix web run build
cp -r web/dist/* internal/server/ui/

# Build binary
go build -o prismcat ./cmd/prismcat

# Run with privacy redaction enabled
PRISMCAT_REDACT_ENABLED=true ./prismcat
```

Open **`http://localhost:8711`** in your browser.

### 2. Docker Compose

Build directly from the repository `Dockerfile` using `docker-compose.yml`:

```yaml
services:
  prismtiger:
    build: .
    image: prismtiger:latest
    container_name: prismtiger
    ports:
      - "8711:8711"
    environment:
      - PRISMCAT_REDACT_ENABLED=true
      - PRISMCAT_REDACT_FAIL_MODE=closed
      - PRISMCAT_DATA_DIR=/app/data
      - PRISMCAT_UI_HOSTS=localhost,127.0.0.1
      - PRISMCAT_PROXY_DOMAINS=localhost
      - PRISMCAT_UI_PASSWORD=your_strong_password
    volumes:
      - ./data:/app/data
    restart: always
```

```bash
docker compose up -d --build
```

### 3. Docker Run

```bash
docker build -t prismtiger:latest .
docker run -d --name prismtiger \
  -p 8711:8711 \
  -e PRISMCAT_REDACT_ENABLED=true \
  -e PRISMCAT_REDACT_FAIL_MODE=closed \
  -e PRISMCAT_UI_HOSTS=localhost,127.0.0.1 \
  -e PRISMCAT_PROXY_DOMAINS=localhost \
  -e PRISMCAT_UI_PASSWORD=your_strong_password \
  -v ./data:/app/data \
  --restart always \
  prismtiger:latest
```

### Key Redaction Environment Variables

Redaction settings are configured via environment variables (detailed reference in [REDACT.md](REDACT.md)):

| Variable | Default | Description |
|---|---|---|
| `PRISMCAT_REDACT_ENABLED` | `false` | Set to `true` or `1` to enable privacy redaction |
| `PRISMCAT_REDACT_FAIL_MODE` | `closed` | `closed` (block oversized/invalid/unsupported requests) or `open` (pass through) |
| `PRISMCAT_REDACT_SECRETS` | `true` | Mask API keys, tokens, private keys, and connection passwords |
| `PRISMCAT_REDACT_PERSONAL` | `true` | Mask emails, phone numbers, and ID/bank card numbers |
| `PRISMCAT_REDACT_MAX_BODY_BYTES` | `10485760` | Max request body bytes buffered for redaction (`10 MiB`) |
| `PRISMCAT_REDACT_WORDS` | empty | Comma-separated custom sensitive terms |
| `PRISMCAT_REDACT_ALLOW` | empty | Comma-separated allowlist values (never masked) |

---

## Attribution & License

- Forked from [paopaoandlingyia/PrismCat](https://github.com/paopaoandlingyia/PrismCat)
- Redaction engine (`internal/redact`) ported from [yetone/magpie](https://github.com/yetone/magpie)
- Licensed under the [MIT License](LICENSE)
