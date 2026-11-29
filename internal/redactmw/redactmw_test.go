package redactmw

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"regexp"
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

func TestMiddlewareFailClosedAndFilters(t *testing.T) {
	var upstreamCalls int
	baseHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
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

	// 2. Default FailModeClosed rejects oversized, malformed, and uninspectable requests
	closedCfg := DefaultConfig()
	closedCfg.Enabled = true
	closedCfg.MaxBodyBytes = 64
	closedHandler := New(closedCfg, baseHandler)

	assertBlocked := func(name string, req *http.Request, wantStatus int) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			before := upstreamCalls
			rec := httptest.NewRecorder()
			closedHandler.ServeHTTP(rec, req)
			if rec.Code != wantStatus {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, wantStatus, rec.Body.String())
			}
			if upstreamCalls != before {
				t.Fatalf("blocked request leaked to downstream handler")
			}
		})
	}

	reqInvalid := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{not valid json "sk-123"`))
	reqInvalid.Header.Set("Content-Type", "application/json")
	assertBlocked("closed-invalid-json", reqInvalid, http.StatusBadRequest)

	reqOversized := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"msg":"`+strings.Repeat("a", 80)+` sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF"}`))
	reqOversized.Header.Set("Content-Type", "application/json")
	assertBlocked("closed-exceeds-max-body", reqOversized, http.StatusRequestEntityTooLarge)

	reqBrotli := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"email":"alice.chen@acme-corp.com"}`))
	reqBrotli.Header.Set("Content-Type", "application/json")
	reqBrotli.Header.Set("Content-Encoding", "br")
	assertBlocked("closed-unsupported-encoding", reqBrotli, http.StatusUnsupportedMediaType)

	reqForm := httptest.NewRequest(http.MethodPost, "/v1/upload", strings.NewReader("email=alice.chen@acme-corp.com"))
	reqForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	assertBlocked("closed-unsupported-content-type", reqForm, http.StatusUnsupportedMediaType)

	reqWS := httptest.NewRequest(http.MethodGet, "/v1/realtime", nil)
	reqWS.Header.Set("Connection", "Upgrade")
	reqWS.Header.Set("Upgrade", "websocket")
	assertBlocked("closed-websocket", reqWS, http.StatusForbidden)

	// Gzip decompression + masking + unmasking round-trip (larger limit)
	t.Run("gzip-json-masked-and-unmasked", func(t *testing.T) {
		gzCfg := DefaultConfig()
		gzCfg.Enabled = true
		var seenUpstream string
		gzUpstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			seenUpstream = string(b)
			if r.Header.Get("Content-Encoding") != "" {
				t.Fatalf("expected Content-Encoding to be stripped, got %q", r.Header.Get("Content-Encoding"))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(b)
		})
		h := New(gzCfg, gzUpstream)

		const key = "sk-proj-GzipSecretKeyAbCdEfGhIjKlMnOpQrStUvWxYz01234567"
		var gzBuf bytes.Buffer
		zw := gzip.NewWriter(&gzBuf)
		_, _ = zw.Write([]byte(fmt.Sprintf(`{"prompt":"%s"}`, key)))
		_ = zw.Close()

		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", &gzBuf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if strings.Contains(seenUpstream, key) {
			t.Fatalf("upstream received plaintext secret from gzip body: %s", seenUpstream)
		}
		if !strings.Contains(rec.Body.String(), key) {
			t.Fatalf("response was not unmasked back to client: %s", rec.Body.String())
		}
	})

	// Gzip bomb exceeding MaxBodyBytes must fail closed with 413
	t.Run("closed-gzip-bomb-exceeds-limit", func(t *testing.T) {
		var gzBuf bytes.Buffer
		zw := gzip.NewWriter(&gzBuf)
		_, _ = zw.Write([]byte(`{"msg":"` + strings.Repeat("A", 512) + `"}`))
		_ = zw.Close()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", &gzBuf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		before := upstreamCalls
		rec := httptest.NewRecorder()
		closedHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge || upstreamCalls != before {
			t.Fatalf("expected 413 without upstream call, got code=%d calls=%d", rec.Code, upstreamCalls-before)
		}
	})

	// text/plain body is actively masked in closed mode
	t.Run("text-plain-masked", func(t *testing.T) {
		txtCfg := DefaultConfig()
		txtCfg.Enabled = true
		var seenUpstream string
		txtUpstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			seenUpstream = string(b)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(b)
		})
		h := New(txtCfg, txtUpstream)
		req := httptest.NewRequest(http.MethodPost, "/v1/text", strings.NewReader("email alice.chen@acme-corp.com"))
		req.Header.Set("Content-Type", "text/plain")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d", rec.Code)
		}
		if strings.Contains(seenUpstream, "alice.chen@acme-corp.com") {
			t.Fatalf("text/plain secret leaked upstream: %s", seenUpstream)
		}
		if rec.Body.String() != "email alice.chen@acme-corp.com" {
			t.Fatalf("text/plain response mismatch: %q", rec.Body.String())
		}
	})

	// 3. Explicit FailModeOpen preserves passthrough behavior
	openCfg := DefaultConfig()
	openCfg.Enabled = true
	openCfg.FailMode = FailModeOpen
	openCfg.MaxBodyBytes = 64
	openHandler := New(openCfg, baseHandler)

	t.Run("open-invalid-json", func(t *testing.T) {
		raw := `{not valid json sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF`
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		openHandler.ServeHTTP(rec, req)
		if rec.Body.String() != raw {
			t.Fatalf("invalid JSON not passed through verbatim: got %q", rec.Body.String())
		}
	})

	t.Run("open-exceeds-max-body", func(t *testing.T) {
		raw := `{"msg":"` + strings.Repeat("a", 80) + ` sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		openHandler.ServeHTTP(rec, req)
		if rec.Body.String() != raw {
			t.Fatalf("oversized body corrupted: got len=%d want len=%d", rec.Body.Len(), len(raw))
		}
	})

	t.Run("open-unsupported-encoding", func(t *testing.T) {
		raw := `{"email":"alice.chen@acme-corp.com"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "br")
		rec := httptest.NewRecorder()
		openHandler.ServeHTTP(rec, req)
		if rec.Body.String() != raw {
			t.Fatalf("br request body modified: got %q", rec.Body.String())
		}
	})
}

func TestVaultNonceAndJSONEdgeCases(t *testing.T) {
	const key = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF"
	v1 := NewVault()
	v2 := NewVault()
	t1 := v1.Put("API_KEY", key)
	t2 := v2.Put("API_KEY", key)
	if t1 == t2 {
		t.Fatalf("independent vaults must use unpredictable nonces, both got %q", t1)
	}
	re := regexp.MustCompile(`^\{\{REDACTED_[0-9a-f]{8}_1\}\}$`)
	if !re.MatchString(t1) || !re.MatchString(t2) {
		t.Fatalf("unexpected placeholder format: %q / %q", t1, t2)
	}

	cfg := DefaultConfig()
	cfg.Enabled = true
	masker := NewJSONMasker(cfg)
	v := NewVault()

	// Mask JSON object keys, top-level scalar string, and nested objects inside signature
	payload := fmt.Sprintf(`{"%s":"v","signature":{"secret":"%s"}}`, "alice.chen@acme-corp.com", key)
	masked, count, err := masker.MaskBody([]byte(payload), v)
	if err != nil || count < 2 {
		t.Fatalf("MaskBody failed: count=%d err=%v (masked=%s)", count, err, masked)
	}
	if strings.Contains(string(masked), "alice.chen@acme-corp.com") || strings.Contains(string(masked), key) {
		t.Fatalf("secret leaked in JSON key or nested signature: %s", masked)
	}

	// String-valued signature stays untouched to preserve provider verification
	sigPayload := fmt.Sprintf(`{"signature":"%s"}`, key)
	sigMasked, sigCount, err := masker.MaskBody([]byte(sigPayload), NewVault())
	if err != nil || sigCount != 0 || string(sigMasked) != sigPayload {
		t.Fatalf("string signature should be skipped, got count=%d err=%v body=%s", sigCount, err, sigMasked)
	}

	// Top-level JSON string
	topMasked, topCount, err := masker.MaskBody([]byte(fmt.Sprintf("%q", key)), NewVault())
	if err != nil || topCount != 1 || strings.Contains(string(topMasked), key) {
		t.Fatalf("top-level JSON string not masked: %s (count=%d err=%v)", topMasked, topCount, err)
	}
}

func TestSanitizerQueryReplayAndLogBody(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.MaxBodyBytes = 128
	s := NewSanitizer(cfg)

	q := s.SanitizeQuery("key=AIzaSyDummyKey1234567890123456789012345&model=gemini-2.5-flash&token=secret123")
	if strings.Contains(q, "AIzaSy") || strings.Contains(q, "secret123") || !strings.Contains(q, "model=gemini-2.5-flash") {
		t.Fatalf("unexpected sanitized query: %s", q)
	}

	u := s.SanitizeURL("https://user:pass123@generativelanguage.googleapis.com/v1beta/models?key=AIzaSyDummyKey1234567890123456789012345")
	if strings.Contains(u, "pass123") || strings.Contains(u, "AIzaSy") {
		t.Fatalf("unexpected sanitized URL: %s", u)
	}

	oversizedLog := s.SanitizeBodyForLog("application/json", []byte(strings.Repeat("a", 200)))
	if !strings.HasPrefix(string(oversizedLog), "[REDACTED:") {
		t.Fatalf("expected closed-mode placeholder for oversized log body, got %q", oversizedLog)
	}

	// Replay rejection when oversized, and mask/unmask when valid
	_, _, _, code, _ := s.RedactReplay(map[string]string{"Content-Type": "application/json"}, strings.Repeat("a", 200))
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized replay, got %d", code)
	}

	const key = "sk-proj-ReplaySecretKeyAbCdEfGhIjKlMnOpQrStUvWxYz123456"
	maskedBody, v, masked, code, errMsg := s.RedactReplay(
		map[string]string{"Content-Type": "application/json"},
		fmt.Sprintf(`{"prompt":"%s"}`, key),
	)
	if code != 0 || !masked || strings.Contains(maskedBody, key) {
		t.Fatalf("RedactReplay failed: masked=%v code=%d err=%s body=%s", masked, code, errMsg, maskedBody)
	}
	restored := s.UnmaskBytes("application/json", []byte(maskedBody), v)
	if !strings.Contains(string(restored), key) {
		t.Fatalf("UnmaskBytes did not restore secret: %s", restored)
	}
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
