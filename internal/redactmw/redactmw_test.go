package redactmw

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestJSONMaskerNestedAndEscaping(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Words = []string{`secret"quote` + "\n" + `line\slash&<>`}

	masker := NewJSONMasker(cfg)
	vault := NewVault()

	payload := map[string]any{
		"model": "gpt-4o",
		"seed":  json.Number("9007199254740993"),
		"messages": []any{
			map[string]any{
				"role":    "user",
				"content": "Key: sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF and email alice.chen@acme-corp.com",
			},
			map[string]any{
				"role": "user",
				"nested": map[string]any{
					"items": []any{
						"Repeat key: sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF",
						`Special: secret"quote` + "\n" + `line\slash&<>`,
					},
				},
			},
		},
	}
	rawBytes, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	maskedBytes, count, err := masker.MaskBody(rawBytes, vault)
	if err != nil {
		t.Fatalf("MaskBody error: %v", err)
	}
	if count < 4 {
		t.Fatalf("expected at least 4 replacements, got %d", count)
	}
	if !json.Valid(maskedBytes) {
		t.Fatalf("masked output is not valid JSON: %s", maskedBytes)
	}
	// Ensure no raw sensitive values remain
	for _, forbidden := range []string{
		"sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF",
		"alice.chen@acme-corp.com",
		`secret\"quote`,
	} {
		if strings.Contains(string(maskedBytes), forbidden) {
			t.Fatalf("masked JSON still contains %q: %s", forbidden, maskedBytes)
		}
	}
	// Ensure numeric precision and skipped keys are preserved
	if !strings.Contains(string(maskedBytes), "9007199254740993") {
		t.Fatalf("large integer precision lost: %s", maskedBytes)
	}
	if !strings.Contains(string(maskedBytes), `"model":"gpt-4o"`) {
		t.Fatalf("model field altered: %s", maskedBytes)
	}

	// Unmask the entire JSON back with JSON string escaping enabled
	var out bytes.Buffer
	unmasker := NewStreamUnmasker(&out, vault, true)
	if _, err := unmasker.Write(maskedBytes); err != nil {
		t.Fatalf("unmask write: %v", err)
	}
	if err := unmasker.Close(); err != nil {
		t.Fatalf("unmask close: %v", err)
	}

	if !json.Valid(out.Bytes()) {
		t.Fatalf("unmasked output is not valid JSON: %s", out.String())
	}

	var got map[string]any
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	dec.UseNumber()
	if err := dec.Decode(&got); err != nil {
		t.Fatalf("decode unmasked JSON: %v", err)
	}

	msgs := got["messages"].([]any)
	nested := msgs[1].(map[string]any)["nested"].(map[string]any)
	items := nested["items"].([]any)
	wantSpecial := `Special: secret"quote` + "\n" + `line\slash&<>`
	if items[1].(string) != wantSpecial {
		t.Fatalf("escaped secret round-trip mismatch:\ngot:  %q\nwant: %q", items[1].(string), wantSpecial)
	}
}

func TestStreamUnmaskerChunkBoundaries(t *testing.T) {
	vault := NewVault()
	t1 := vault.Put("API_KEY", "sk-secret-value-1")
	t2 := vault.Put("SECRET", "line1\nline2\"quoted\"\\end")

	sseStream := fmt.Sprintf(
		": ping\n\ndata: {\"delta\":\"key=%s\"}\n\ndata: {\"delta\":\"extra={%s and %s}\"}\n\ndata: [DONE]\n\n",
		t1, t1, t2,
	)
	want := fmt.Sprintf(
		": ping\n\ndata: {\"delta\":\"key=%s\"}\n\ndata: {\"delta\":\"extra={%s and %s}\"}\n\ndata: [DONE]\n\n",
		"sk-secret-value-1", "sk-secret-value-1", `line1\nline2\"quoted\"\\end`,
	)

	runWithChunks := func(name string, chunkSizes []int) {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			u := NewStreamUnmasker(&out, vault, true)
			data := []byte(sseStream)
			idx := 0
			for pos := 0; pos < len(data); {
				sz := chunkSizes[idx%len(chunkSizes)]
				if sz <= 0 {
					sz = 1
				}
				end := min(pos+sz, len(data))
				if _, err := u.Write(data[pos:end]); err != nil {
					t.Fatalf("Write failed at pos %d: %v", pos, err)
				}
				pos = end
				idx++
			}
			if err := u.Close(); err != nil {
				t.Fatalf("Close failed: %v", err)
			}
			if out.String() != want {
				t.Fatalf("mismatch:\ngot:  %q\nwant: %q", out.String(), want)
			}
		})
	}

	runWithChunks("1-byte", []int{1})
	runWithChunks("3-byte", []int{3})
	runWithChunks("7-byte", []int{7})

	rng := rand.New(rand.NewSource(42))
	for iter := 0; iter < 50; iter++ {
		sizes := make([]int, 16)
		for i := range sizes {
			sizes[i] = 1 + rng.Intn(9)
		}
		runWithChunks(fmt.Sprintf("random-%d", iter), sizes)
	}
}

func TestStreamUnmaskerPassthroughBraces(t *testing.T) {
	vault := NewVault()
	tok := vault.Put("API_KEY", "sk-real-key-1234567890")

	input := "template {{variable}} and {{user.name}} and {{REDACTED_abc}} and {{REDACTED_999}} and " +
		"{{REDACTED_12345678901234567890123}} and real " + tok + " trailing {{REDAC"
	want := "template {{variable}} and {{user.name}} and {{REDACTED_abc}} and {{REDACTED_999}} and " +
		"{{REDACTED_12345678901234567890123}} and real sk-real-key-1234567890 trailing {{REDAC"

	var out bytes.Buffer
	u := NewStreamUnmasker(&out, vault, false)
	// Feed 2 bytes at a time to stress sliding window + EOF flush
	for i := 0; i < len(input); i += 2 {
		end := min(i+2, len(input))
		if _, err := u.Write([]byte(input[i:end])); err != nil {
			t.Fatalf("Write error: %v", err)
		}
	}
	if err := u.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	if out.String() != want {
		t.Fatalf("passthrough mismatch:\ngot:  %q\nwant: %q", out.String(), want)
	}
}

func TestMiddlewareFailOpenAndFilters(t *testing.T) {
	baseHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Seen-Accept-Encoding", r.Header.Get("Accept-Encoding"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})

	// 1. Disabled returns original handler directly
	disabledCfg := DefaultConfig()
	if got := New(disabledCfg, baseHandler); fmt.Sprintf("%p", got) != fmt.Sprintf("%p", baseHandler) {
		t.Fatalf("disabled middleware should return next directly")
	}

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.MaxBodyBytes = 64
	h := New(cfg, baseHandler)

	// 2. Invalid JSON fails open with original bytes preserved
	t.Run("invalid-json", func(t *testing.T) {
		raw := `{not valid json sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF`
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Body.String() != raw {
			t.Fatalf("invalid JSON not passed through verbatim: got %q", rec.Body.String())
		}
	})

	// 3. Body exceeding MaxBodyBytes splices back losslessly
	t.Run("exceeds-max-body", func(t *testing.T) {
		raw := `{"msg":"` + strings.Repeat("a", 80) + ` sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Body.String() != raw {
			t.Fatalf("oversized body corrupted: got len=%d want len=%d", rec.Body.Len(), len(raw))
		}
	})

	// 4. Non-JSON Content-Type passes through untouched
	t.Run("non-json-content-type", func(t *testing.T) {
		raw := "email alice.chen@acme-corp.com"
		req := httptest.NewRequest(http.MethodPost, "/v1/upload", strings.NewReader(raw))
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Body.String() != raw {
			t.Fatalf("text/plain body modified: got %q", rec.Body.String())
		}
	})

	// 5. Compressed request body passes through untouched
	t.Run("gzip-request-body", func(t *testing.T) {
		raw := `{"email":"alice.chen@acme-corp.com"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Body.String() != raw {
			t.Fatalf("gzip request body modified: got %q", rec.Body.String())
		}
	})
}

func TestMiddlewareHighConcurrencyRace(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true

	// Echo handler that asserts upstream never sees raw secrets and echoes masked body back
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if strings.Contains(string(body), "sk-proj-ConcKey") || strings.Contains(string(body), "@tenant-") {
			http.Error(w, "raw secret leaked to upstream: "+string(body), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})

	h := New(cfg, upstream)

	const workers = 64
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := fmt.Sprintf("sk-proj-ConcKey%04dAbCdEfGhIjKlMnOpQrStUvWxYz01234567", id)
			email := fmt.Sprintf("user%04d@tenant-%04d.acme.io", id, id)
			reqBody := fmt.Sprintf(`{"messages":[{"role":"user","content":"key=%s email=%s"}]}`, key, email)

			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(reqBody))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept-Encoding", "gzip, br")
			rec := httptest.NewRecorder()

			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				errCh <- fmt.Errorf("worker %d: status=%d body=%s", id, rec.Code, rec.Body.String())
				return
			}
			got := rec.Body.String()
			if !strings.Contains(got, key) || !strings.Contains(got, email) {
				errCh <- fmt.Errorf("worker %d: missing own secrets in %s", id, got)
				return
			}
			// Ensure no other worker's secret leaked into this response
			otherKey := fmt.Sprintf("sk-proj-ConcKey%04d", (id+1)%workers)
			if strings.Contains(got, otherKey) {
				errCh <- fmt.Errorf("worker %d: cross-request contamination detected: %s", id, got)
				return
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}
