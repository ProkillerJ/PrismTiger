package redactmw

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/paopaoandlingyia/PrismCat/internal/redact"
)

var sensitiveQueryParams = map[string]bool{
	"key":          true,
	"api_key":      true,
	"apikey":       true,
	"token":        true,
	"access_token": true,
	"auth":         true,
	"secret":       true,
	"password":     true,
	"sig":          true,
	"signature":    true,
}

var extraSensitiveHeaders = map[string]bool{
	"cookie":              true,
	"set-cookie":          true,
	"proxy-authorization": true,
	"x-goog-api-key":      true,
	"x-auth-token":        true,
	"x-auth-key":          true,
}

// Sanitizer provides stateless log sanitization and replay-endpoint redaction
// reusing the active redactmw Config and JSONMasker rules.
type Sanitizer struct {
	cfg    Config
	masker *JSONMasker
}

// NewSanitizerFromEnv creates a Sanitizer from environment configuration.
func NewSanitizerFromEnv() *Sanitizer {
	return NewSanitizer(LoadFromEnv())
}

// NewSanitizer creates a Sanitizer from cfg.
func NewSanitizer(cfg Config) *Sanitizer {
	cfg = cfg.normalized()
	if !cfg.Enabled {
		return &Sanitizer{cfg: cfg}
	}
	return &Sanitizer{
		cfg:    cfg,
		masker: NewJSONMasker(cfg),
	}
}

// Enabled reports whether redaction is active.
func (s *Sanitizer) Enabled() bool {
	return s != nil && s.cfg.Enabled && s.masker != nil
}

// SanitizeQuery redacts sensitive query parameter values and regex-matched secrets.
func (s *Sanitizer) SanitizeQuery(rawQuery string) string {
	if !s.Enabled() || rawQuery == "" {
		return rawQuery
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		masked, _ := redact.MaskWith(rawQuery, s.masker.opts, staticPlaceholder)
		return masked
	}
	changed := false
	for k, vv := range vals {
		isSensitiveParam := sensitiveQueryParams[strings.ToLower(k)]
		for i, v := range vv {
			if isSensitiveParam && v != "" {
				vv[i] = "{{REDACTED}}"
				changed = true
				continue
			}
			if masked, n := redact.MaskWith(v, s.masker.opts, staticPlaceholder); n > 0 {
				vv[i] = masked
				changed = true
			}
		}
	}
	if !changed {
		return rawQuery
	}
	return vals.Encode()
}

// SanitizeURL redacts query parameters and embedded credentials in a URL string.
func (s *Sanitizer) SanitizeURL(rawURL string) string {
	if !s.Enabled() || rawURL == "" {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		masked, _ := redact.MaskWith(rawURL, s.masker.opts, staticPlaceholder)
		return masked
	}
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			u.User = url.UserPassword(u.User.Username(), "{{REDACTED}}")
		}
	}
	if u.RawQuery != "" {
		u.RawQuery = s.SanitizeQuery(u.RawQuery)
	}
	return u.String()
}

// SanitizeHeaderValue masks sensitive values inside an HTTP header value when
// redaction is enabled.
func (s *Sanitizer) SanitizeHeaderValue(name, value string) string {
	if !s.Enabled() || value == "" {
		return value
	}
	if extraSensitiveHeaders[strings.ToLower(strings.TrimSpace(name))] {
		return "***"
	}
	masked, n := redact.MaskWith(value, s.masker.opts, staticPlaceholder)
	if n > 0 {
		return masked
	}
	return value
}

// SanitizeBodyForLog masks raw request bodies captured internally (e.g. after
// request_overrides). If the body cannot be safely inspected in closed fail-mode,
// it returns a static placeholder notice instead of raw plaintext.
func (s *Sanitizer) SanitizeBodyForLog(contentType string, body []byte) []byte {
	if !s.Enabled() || len(bytes.TrimSpace(body)) == 0 {
		return body
	}
	if int64(len(body)) > s.cfg.MaxBodyBytes {
		if s.cfg.failClosed() {
			return []byte("[REDACTED: body exceeded max_body_bytes]")
		}
		return body
	}
	kind := classifyContentType(contentType)
	if kind == payloadUnsupported {
		if json.Valid(body) {
			kind = payloadJSON
		} else if s.cfg.failClosed() {
			return []byte("[REDACTED: unsupported content-type]")
		} else {
			return body
		}
	}
	vault := NewVault()
	masked, _, err := redactPayload(s.masker, kind, body, vault)
	if err != nil {
		if s.cfg.failClosed() {
			return []byte("[REDACTED: invalid json body]")
		}
		return body
	}
	return masked
}

// RedactReplay masks an outbound replay body from the UI Playground.
// When fail-closed mode rejects the payload, statusCode is non-zero (>= 400).
func (s *Sanitizer) RedactReplay(headers map[string]string, rawBody string) (maskedBody string, vault *Vault, masked bool, statusCode int, errMsg string) {
	if !s.Enabled() || strings.TrimSpace(rawBody) == "" {
		return rawBody, nil, false, 0, ""
	}
	if enc := headerLookupCI(headers, "Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		if s.cfg.failClosed() {
			return "", nil, false, http.StatusUnsupportedMediaType, "脱敏模式已开启：不支持对该 Content-Encoding 的重放请求脱敏"
		}
		return rawBody, nil, false, 0, ""
	}
	if int64(len(rawBody)) > s.cfg.MaxBodyBytes {
		if s.cfg.failClosed() {
			return "", nil, false, http.StatusRequestEntityTooLarge, "脱敏模式已开启：重放请求体超出 max_body_bytes 限制，已拒绝发送"
		}
		return rawBody, nil, false, 0, ""
	}

	ct := headerLookupCI(headers, "Content-Type")
	kind := classifyContentType(ct)
	if kind == payloadUnsupported {
		if strings.TrimSpace(ct) == "" && json.Valid([]byte(rawBody)) {
			kind = payloadJSON
		} else if s.cfg.failClosed() {
			return "", nil, false, http.StatusUnsupportedMediaType, "脱敏模式已开启：不支持对该 Content-Type 的重放请求脱敏"
		} else {
			return rawBody, nil, false, 0, ""
		}
	}

	v := NewVault()
	out, count, err := redactPayload(s.masker, kind, []byte(rawBody), v)
	if err != nil {
		if s.cfg.failClosed() {
			return "", nil, false, http.StatusBadRequest, "脱敏模式已开启：无效的 JSON 请求体，已拒绝发送"
		}
		return rawBody, nil, false, 0, ""
	}
	if count == 0 {
		return rawBody, nil, false, 0, ""
	}
	return string(out), v, true, 0, ""
}

// UnmaskBytes restores placeholders in a buffered HTTP response body using vault.
func (s *Sanitizer) UnmaskBytes(contentType string, body []byte, vault *Vault) []byte {
	if vault == nil || vault.Len() == 0 || len(body) == 0 {
		return body
	}
	if isBinaryContentType(contentType) {
		return body
	}
	var out bytes.Buffer
	u := NewStreamUnmasker(&out, vault, shouldEscapeJSONResponse(contentType))
	_, _ = u.Write(body)
	_ = u.Close()
	return out.Bytes()
}

func staticPlaceholder(_, _ string) string {
	return "{{REDACTED}}"
}

func headerLookupCI(headers map[string]string, target string) string {
	for k, v := range headers {
		if strings.EqualFold(k, target) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
