package redactmw

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestE2E_JSONAndSSE_WithLogCapture(t *testing.T) {
	const (
		secretKey   = "sk-proj-E2eSecretKeyAbCdEfGhIjKlMnOpQrStUvWxYz987654"
		secretEmail = "founder@prismcat-demo.io"
		secretPhone = "13987654321"
	)

	var (
		mu                   sync.Mutex
		upstreamSeenBodies   []string
		upstreamSeenAccept   []string
		sqliteCapturedBodies []string
	)

	// 1. Mock Upstream LLM Server (supports both normal JSON and chunked SSE streaming)
	mockUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		upstreamSeenBodies = append(upstreamSeenBodies, string(body))
		upstreamSeenAccept = append(upstreamSeenAccept, r.Header.Get("Accept-Encoding"))
		mu.Unlock()

		var reqJSON map[string]any
		if err := json.Unmarshal(body, &reqJSON); err != nil {
			http.Error(w, "invalid json at upstream", http.StatusBadRequest)
			return
		}
		msgs := reqJSON["messages"].([]any)
		prompt := msgs[0].(map[string]any)["content"].(string)

		if r.URL.Query().Get("stream") == "true" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(http.StatusOK)

			flusher, _ := w.(http.Flusher)
			// Emit keepalive comment + SSE payload intentionally split mid-placeholder
			fullEvent := fmt.Sprintf(": ping\n\ndata: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\ndata: [DONE]\n\n", "Echo: "+prompt)
			// Write in 3-byte chunks to force every {{REDACTED_N}} across multiple SSE chunks
			for i := 0; i < len(fullEvent); i += 3 {
				end := min(i+3, len(fullEvent))
				_, _ = w.Write([]byte(fullEvent[i:end]))
				if flusher != nil {
					flusher.Flush()
				}
			}
			return
		}

		respPayload := map[string]any{
			"id": "chatcmpl-test",
			"choices": []any{
				map[string]any{
					"message": map[string]any{
						"role":    "assistant",
						"content": "Echo: " + prompt,
					},
				},
			},
		}
		respBytes, _ := json.Marshal(respPayload)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(respBytes)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(respBytes)
	}))
	defer mockUpstream.Close()

	// 2. Simulated PrismCat Proxy + SQLite capture layer wrapped by redactmw
	simProxy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// Simulate PrismCat's SQLite/Blob request capture
		mu.Lock()
		sqliteCapturedBodies = append(sqliteCapturedBodies, string(body))
		mu.Unlock()

		upURL := mockUpstream.URL + r.URL.RequestURI()
		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, upURL, bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for k, vv := range r.Header {
			for _, v := range vv {
				upReq.Header.Add(k, v)
			}
		}

		resp, err := mockUpstream.Client().Do(upReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)

		flusher, _ := w.(http.Flusher)
		buf := make([]byte, 8)
		for {
			n, rerr := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				if flusher != nil {
					flusher.Flush()
				}
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return
			}
		}
	})

	cfg := DefaultConfig()
	cfg.Enabled = true
	proxyServer := httptest.NewServer(New(cfg, simProxy))
	defer proxyServer.Close()

	prompt := fmt.Sprintf("My key is %s, email %s, phone %s, keep {{template_var}} untouched.",
		secretKey, secretEmail, secretPhone)
	reqBody, _ := json.Marshal(map[string]any{
		"model": "gpt-4o",
		"messages": []any{
			map[string]any{"role": "user", "content": prompt},
		},
	})

	// 3A. E2E Normal JSON Request/Response
	t.Run("normal-json", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, proxyServer.URL+"/v1/chat/completions", bytes.NewReader(reqBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept-Encoding", "br, gzip")

		resp, err := proxyServer.Client().Do(req)
		if err != nil {
			t.Fatalf("do json request: %v", err)
		}
		defer resp.Body.Close()

		gotBytes, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode, gotBytes)
		}
		var parsed map[string]any
		if err := json.Unmarshal(gotBytes, &parsed); err != nil {
			t.Fatalf("client received invalid JSON: %v\nbody=%s", err, gotBytes)
		}
		content := parsed["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"].(string)
		wantContent := "Echo: " + prompt
		if content != wantContent {
			t.Fatalf("client JSON content mismatch:\ngot:  %q\nwant: %q", content, wantContent)
		}
	})

	// 3B. E2E SSE Streaming Request/Response
	t.Run("sse-stream", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, proxyServer.URL+"/v1/chat/completions?stream=true", bytes.NewReader(reqBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept-Encoding", "br, gzip")

		resp, err := proxyServer.Client().Do(req)
		if err != nil {
			t.Fatalf("do sse request: %v", err)
		}
		defer resp.Body.Close()

		gotBytes, _ := io.ReadAll(resp.Body)
		got := string(gotBytes)
		if !strings.Contains(got, ": ping\n\n") {
			t.Fatalf("SSE keepalive lost: %q", got)
		}
		if !strings.Contains(got, secretKey) || !strings.Contains(got, secretEmail) || !strings.Contains(got, secretPhone) {
			t.Fatalf("SSE response did not restore all secrets: %q", got)
		}
		if !strings.Contains(got, "{{template_var}}") {
			t.Fatalf("SSE response corrupted ordinary braces: %q", got)
		}
		if strings.Contains(got, "{{REDACTED_") {
			t.Fatalf("SSE response still contains placeholder: %q", got)
		}
		// Verify the SSE data JSON frame is valid JSON
		for _, line := range strings.Split(got, "\n") {
			if strings.HasPrefix(line, "data: {") {
				frame := strings.TrimPrefix(line, "data: ")
				if !json.Valid([]byte(frame)) {
					t.Fatalf("SSE data frame is not valid JSON: %s", frame)
				}
			}
		}
	})

	// 4. Verify neither Upstream nor PrismCat SQLite Capture ever saw plaintext secrets
	mu.Lock()
	defer mu.Unlock()
	if len(upstreamSeenBodies) != 2 || len(sqliteCapturedBodies) != 2 {
		t.Fatalf("expected 2 captured requests, upstream=%d sqlite=%d", len(upstreamSeenBodies), len(sqliteCapturedBodies))
	}
	for i, seen := range upstreamSeenBodies {
		for _, secret := range []string{secretKey, secretEmail, secretPhone} {
			if strings.Contains(seen, secret) {
				t.Fatalf("upstream request %d leaked plaintext secret %q: %s", i, secret, seen)
			}
		}
		if !strings.Contains(seen, "{{REDACTED_1}}") {
			t.Fatalf("upstream request %d missing placeholder: %s", i, seen)
		}
	}
	for i, captured := range sqliteCapturedBodies {
		for _, secret := range []string{secretKey, secretEmail, secretPhone} {
			if strings.Contains(captured, secret) {
				t.Fatalf("SQLite capture %d leaked plaintext secret %q: %s", i, secret, captured)
			}
		}
		if !strings.Contains(captured, "{{REDACTED_1}}") {
			t.Fatalf("SQLite capture %d missing placeholder: %s", i, captured)
		}
	}
}
