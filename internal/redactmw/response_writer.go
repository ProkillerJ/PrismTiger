package redactmw

import (
	"bufio"
	"mime"
	"net"
	"net/http"
	"strings"
)

// unmaskResponseWriter wraps an http.ResponseWriter to unmask placeholders
// in-flight while preserving http.Flusher, http.Hijacker, and ResponseController
// compatibility.
type unmaskResponseWriter struct {
	w           http.ResponseWriter
	vault       *Vault
	wroteHeader bool
	passthrough bool
	unmasker    *StreamUnmasker
}

func newUnmaskResponseWriter(w http.ResponseWriter, vault *Vault) *unmaskResponseWriter {
	return &unmaskResponseWriter{
		w:     w,
		vault: vault,
	}
}

func (rw *unmaskResponseWriter) Header() http.Header {
	return rw.w.Header()
}

func (rw *unmaskResponseWriter) WriteHeader(statusCode int) {
	if rw.wroteHeader {
		return
	}
	rw.wroteHeader = true

	hdr := rw.w.Header()
	encoding := strings.TrimSpace(hdr.Get("Content-Encoding"))
	contentType := hdr.Get("Content-Type")

	if (encoding != "" && !strings.EqualFold(encoding, "identity")) || isBinaryContentType(contentType) {
		rw.passthrough = true
		rw.w.WriteHeader(statusCode)
		return
	}

	// Unmasking may change byte length; remove Content-Length so net/http uses
	// chunked transfer encoding cleanly.
	hdr.Del("Content-Length")
	rw.unmasker = NewStreamUnmasker(rw.w, rw.vault, shouldEscapeJSONResponse(contentType))
	rw.w.WriteHeader(statusCode)
}

func (rw *unmaskResponseWriter) Write(p []byte) (int, error) {
	if !rw.wroteHeader {
		rw.WriteHeader(http.StatusOK)
	}
	if rw.passthrough || rw.unmasker == nil {
		return rw.w.Write(p)
	}
	return rw.unmasker.Write(p)
}

// Flush forwards flushes to the underlying http.Flusher so SSE chunks stream
// without buffering stalls.
func (rw *unmaskResponseWriter) Flush() {
	if f, ok := rw.w.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack delegates to the underlying http.Hijacker when supported.
func (rw *unmaskResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := rw.w.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController.
func (rw *unmaskResponseWriter) Unwrap() http.ResponseWriter {
	return rw.w
}

// Close flushes any trailing incomplete prefix held by the sliding window.
func (rw *unmaskResponseWriter) Close() error {
	if rw.unmasker == nil {
		return nil
	}
	err := rw.unmasker.Close()
	rw.Flush()
	return err
}

func shouldEscapeJSONResponse(contentType string) bool {
	if contentType == "" {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		lower := strings.ToLower(contentType)
		return strings.Contains(lower, "json") || strings.Contains(lower, "text/event-stream")
	}
	mediaType = strings.ToLower(mediaType)
	return mediaType == "application/json" ||
		strings.HasSuffix(mediaType, "+json") ||
		mediaType == "application/x-ndjson" ||
		mediaType == "application/ndjson" ||
		mediaType == "application/jsonl" ||
		mediaType == "text/event-stream"
}

func isBinaryContentType(contentType string) bool {
	if contentType == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(mediaType)
	switch {
	case strings.HasPrefix(mediaType, "image/"),
		strings.HasPrefix(mediaType, "audio/"),
		strings.HasPrefix(mediaType, "video/"),
		strings.HasPrefix(mediaType, "font/"),
		mediaType == "application/octet-stream",
		mediaType == "application/pdf",
		mediaType == "application/zip",
		mediaType == "application/gzip":
		return true
	default:
		return false
	}
}
