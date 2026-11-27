package redactmw

import (
	"bytes"
	"io"
	"log"
	"mime"
	"net/http"
	"strings"
)

// Middleware masks sensitive string values in outbound JSON requests before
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
	log.Printf("🔒 PrismCat 隐私脱敏中间件已启用 (secrets=%v, personal=%v, max_body=%d)",
		cfg.Secrets, cfg.Personal, cfg.MaxBodyBytes)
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
	if !shouldInspectRequest(r) {
		m.next.ServeHTTP(w, r)
		return
	}

	origBody := r.Body
	limit := m.cfg.MaxBodyBytes
	rawBody, exceeded, err := readBodyBounded(origBody, limit)
	if err != nil {
		// Fail-open: restore any bytes already read and let downstream handle it.
		r.Body = &multiReadCloser{
			Reader: io.MultiReader(bytes.NewReader(rawBody), origBody),
			closer: origBody,
		}
		m.next.ServeHTTP(w, r)
		return
	}
	if exceeded {
		// Body exceeded MaxBodyBytes: splice back losslessly and pass through.
		r.Body = &multiReadCloser{
			Reader: io.MultiReader(bytes.NewReader(rawBody), origBody),
			closer: origBody,
		}
		m.next.ServeHTTP(w, r)
		return
	}
	_ = origBody.Close()

	vault := NewVault()
	maskedBody, count, maskErr := m.masker.MaskBody(rawBody, vault)
	if maskErr != nil || count == 0 {
		// Non-JSON body or no sensitive values matched: pass through untouched.
		r.Body = io.NopCloser(bytes.NewReader(rawBody))
		r.ContentLength = int64(len(rawBody))
		m.next.ServeHTTP(w, r)
		return
	}

	// Replace request body with masked JSON so both upstream and PrismCat's
	// SQLite/live logger only ever see redacted placeholders.
	r.Body = io.NopCloser(bytes.NewReader(maskedBody))
	r.ContentLength = int64(len(maskedBody))
	r.Header.Del("Content-Length")
	// Force uncompressed plaintext upstream responses for reliable stream unmasking.
	r.Header.Del("Accept-Encoding")

	rw := newUnmaskResponseWriter(w, vault)
	defer func() {
		_ = rw.Close()
	}()

	m.next.ServeHTTP(rw, r)
}

func shouldInspectRequest(r *http.Request) bool {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return false
	}
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return false
	}
	if isWebSocketRequest(r.Header) {
		return false
	}
	if enc := strings.TrimSpace(r.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
		return false
	}
	return isJSONContentType(r.Header.Get("Content-Type"))
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(mediaType)
	return mediaType == "application/json" ||
		(strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json"))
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
