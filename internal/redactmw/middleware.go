package redactmw

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"strings"
)

var errUnsupportedContentType = errors.New("unsupported content type for redaction")

type payloadKind int

const (
	payloadUnsupported payloadKind = iota
	payloadJSON
	payloadText
)

// Middleware masks sensitive string values in outbound JSON/text requests before
// passing them to the next handler (e.g. PrismCat's proxy) and restores them
// in-flight on the response path.
type Middleware struct {
	cfg    Config
	masker *JSONMasker
	next   http.Handler
}

// Wrap loads configuration from environment variables and wraps next when
// PRISMCAT_REDACT_ENABLED is enabled. When disabled, it returns next directly
// with zero runtime overhead.
func Wrap(next http.Handler) http.Handler {
	cfg := LoadFromEnv()
	if !cfg.Enabled {
		return next
	}
	log.Printf("🔒 PrismTiger 隐私脱敏中间件已启用 (fail_mode=%s, secrets=%v, personal=%v, max_body=%d)",
		cfg.FailMode, cfg.Secrets, cfg.Personal, cfg.MaxBodyBytes)
	return New(cfg, next)
}

// New creates a redaction middleware wrapping next with the given Config.
// When cfg.Enabled is false, next is returned directly.
func New(cfg Config, next http.Handler) http.Handler {
	cfg = cfg.normalized()
	if !cfg.Enabled {
		return next
	}
	return &Middleware{
		cfg:    cfg,
		masker: NewJSONMasker(cfg),
		next:   next,
	}
}

func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil {
		m.next.ServeHTTP(w, r)
		return
	}
	if isWebSocketRequest(r.Header) {
		if m.cfg.failClosed() {
			http.Error(w, "redaction enabled: websocket upgrade blocked in closed fail-mode", http.StatusForbidden)
			return
		}
		m.next.ServeHTTP(w, r)
		return
	}
	if !hasInspectableBody(r) {
		m.next.ServeHTTP(w, r)
		return
	}

	origBody := r.Body
	limit := m.cfg.MaxBodyBytes
	enc := strings.TrimSpace(r.Header.Get("Content-Encoding"))
	rawBody, plainBody, _, exceeded, unsupportedEnc, err := readAndDecodeBody(origBody, enc, limit)
	if unsupportedEnc {
		if m.cfg.failClosed() {
			_ = origBody.Close()
			http.Error(w, "redaction enabled: unsupported Content-Encoding", http.StatusUnsupportedMediaType)
			return
		}
		m.next.ServeHTTP(w, r)
		return
	}
	if err != nil {
		if m.cfg.failClosed() {
			_ = origBody.Close()
			http.Error(w, "redaction enabled: failed to read or decode request body", http.StatusBadRequest)
			return
		}
		r.Body = &multiReadCloser{
			Reader: io.MultiReader(bytes.NewReader(rawBody), origBody),
			closer: origBody,
		}
		m.next.ServeHTTP(w, r)
		return
	}
	if exceeded {
		if m.cfg.failClosed() {
			_ = origBody.Close()
			http.Error(w, "redaction enabled: request body exceeds max_body_bytes", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = &multiReadCloser{
			Reader: io.MultiReader(bytes.NewReader(rawBody), origBody),
			closer: origBody,
		}
		m.next.ServeHTTP(w, r)
		return
	}
	_ = origBody.Close()

	if len(bytes.TrimSpace(plainBody)) == 0 {
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
		r.ContentLength = int64(len(rawBody))
		m.next.ServeHTTP(w, r)
		return
	}

	kind := classifyContentType(r.Header.Get("Content-Type"))
	if kind == payloadUnsupported {
		if m.cfg.failClosed() {
			http.Error(w, "redaction enabled: unsupported Content-Type for redaction", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
		r.ContentLength = int64(len(rawBody))
		m.next.ServeHTTP(w, r)
		return
	}

	vault := NewVault()
	maskedBody, count, maskErr := redactPayload(m.masker, kind, plainBody, vault)
	if maskErr != nil {
		if m.cfg.failClosed() {
			http.Error(w, "redaction enabled: invalid JSON request body", http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
		r.ContentLength = int64(len(rawBody))
		m.next.ServeHTTP(w, r)
		return
	}
	if count == 0 {
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
		r.ContentLength = int64(len(rawBody))
		m.next.ServeHTTP(w, r)
		return
	}

	// Replace request body with masked content so both upstream and PrismTiger's
	// SQLite/live logger only ever see redacted placeholders.
	r.Body = io.NopCloser(bytes.NewReader(maskedBody))
	r.ContentLength = int64(len(maskedBody))
	r.Header.Del("Content-Length")
	r.Header.Del("Content-Encoding")
	// Force uncompressed plaintext upstream responses for reliable stream unmasking.
	r.Header.Del("Accept-Encoding")

	rw := newUnmaskResponseWriter(w, vault)
	defer func() {
		_ = rw.Close()
	}()

	m.next.ServeHTTP(rw, r)
}

func hasInspectableBody(r *http.Request) bool {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return false
	}
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

func classifyContentType(ct string) payloadKind {
	if strings.TrimSpace(ct) == "" {
		return payloadUnsupported
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return payloadUnsupported
	}
	mediaType = strings.ToLower(mediaType)
	if mediaType == "application/json" ||
		(strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json")) {
		return payloadJSON
	}
	if strings.HasPrefix(mediaType, "text/") {
		return payloadText
	}
	return payloadUnsupported
}

func redactPayload(masker *JSONMasker, kind payloadKind, plainBody []byte, vault *Vault) ([]byte, int, error) {
	if len(bytes.TrimSpace(plainBody)) == 0 {
		return plainBody, 0, nil
	}
	switch kind {
	case payloadJSON:
		return masker.MaskBody(plainBody, vault)
	case payloadText:
		masked, count := masker.MaskText(string(plainBody), vault)
		return []byte(masked), count, nil
	default:
		return nil, 0, errUnsupportedContentType
	}
}

func readAndDecodeBody(body io.Reader, contentEncoding string, limit int64) (rawBody, plainBody []byte, wasGzip, exceeded, unsupportedEnc bool, err error) {
	switch {
	case contentEncoding == "" || strings.EqualFold(contentEncoding, "identity"):
		rawBody, exceeded, err = readBodyBounded(body, limit)
		plainBody = rawBody
		return rawBody, plainBody, false, exceeded, false, err
	case strings.EqualFold(contentEncoding, "gzip"):
		rawBody, exceeded, err = readBodyBounded(body, limit)
		if err != nil || exceeded || len(rawBody) == 0 {
			return rawBody, nil, true, exceeded, false, err
		}
		gz, gzErr := gzip.NewReader(bytes.NewReader(rawBody))
		if gzErr != nil {
			return rawBody, nil, true, false, false, gzErr
		}
		defer gz.Close()
		plainBody, exceeded, err = readBodyBounded(gz, limit)
		return rawBody, plainBody, true, exceeded, false, err
	default:
		return nil, nil, false, false, true, nil
	}
}

func isWebSocketRequest(h http.Header) bool {
	if !strings.EqualFold(strings.TrimSpace(h.Get("Upgrade")), "websocket") {
		return false
	}
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

func readBodyBounded(body io.Reader, limit int64) ([]byte, bool, error) {
	lr := io.LimitReader(body, limit+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return data, false, err
	}
	if int64(len(data)) > limit {
		return data, true, nil
	}
	return data, false, nil
}

type multiReadCloser struct {
	io.Reader
	closer io.Closer
}

func (m *multiReadCloser) Close() error {
	if m.closer != nil {
		return m.closer.Close()
	}
	return nil
}
