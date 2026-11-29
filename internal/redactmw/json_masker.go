package redactmw

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/paopaoandlingyia/PrismCat/internal/redact"
)

// ErrInvalidJSON is returned when a request body is not valid JSON.
var ErrInvalidJSON = errors.New("invalid json body")

// defaultSkipKeys only skips opaque cryptographic signature string fields so
// LLM provider signature verification is preserved without hiding nested objects.
var defaultSkipKeys = map[string]bool{
	"signature":         true,
	"thought_signature": true,
	"thoughtSignature":  true,
	"encrypted_content": true,
}

// JSONMasker recursively traverses JSON values and masks only string values,
// preserving JSON keys, numeric precision, and overall structure.
type JSONMasker struct {
	opts     redact.Options
	skipKeys map[string]bool
}

// NewJSONMasker creates a JSONMasker from Config.
func NewJSONMasker(cfg Config) *JSONMasker {
	rules, _ := redact.CheckRules(cfg.Rules)
	return &JSONMasker{
		opts: redact.Options{
			Secrets:      cfg.Secrets,
			Personal:     cfg.Personal,
			Words:        cfg.Words,
			WordsAnyCase: cfg.WordsAnyCase,
			WordsWhole:   cfg.WordsWhole,
			Allow:        cfg.Allow,
			Rules:        rules,
		},
		skipKeys: defaultSkipKeys,
	}
}

// MaskBody parses body as JSON, recursively masks string values into vault,
// and re-encodes without HTML escaping. If nothing is masked, it returns the
// original body untouched.
func (m *JSONMasker) MaskBody(body []byte, vault *Vault) ([]byte, int, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return body, 0, nil
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()

	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, 0, ErrInvalidJSON
	}
	// Reject trailing non-whitespace tokens after the root JSON value.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, 0, ErrInvalidJSON
	}

	switch root.(type) {
	case map[string]any, []any, string:
	default:
		return body, 0, nil
	}

	maskedRoot, count := m.walk(root, vault)
	if count == 0 {
		return body, 0, nil
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(maskedRoot); err != nil {
		return nil, 0, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, count, nil
}

// MaskText masks sensitive patterns in plain text using vault.
func (m *JSONMasker) MaskText(text string, vault *Vault) (string, int) {
	return redact.MaskWith(text, m.opts, vault.Put)
}

func (m *JSONMasker) walk(v any, vault *Vault) (any, int) {
	switch val := v.(type) {
	case string:
		return redact.MaskWith(val, m.opts, vault.Put)
	case map[string]any:
		total := 0
		type keyRename struct {
			oldKey string
			newKey string
			elem   any
		}
		var renames []keyRename
		for k, elem := range val {
			_, isStr := elem.(string)
			newElem := elem
			if !(m.skipKeys[k] && isStr) {
				var n int
				newElem, n = m.walk(elem, vault)
				if n > 0 {
					val[k] = newElem
					total += n
				}
			}
			newKey, kn := redact.MaskWith(k, m.opts, vault.Put)
			if kn > 0 {
				total += kn
				renames = append(renames, keyRename{oldKey: k, newKey: newKey, elem: newElem})
			}
		}
		for _, r := range renames {
			delete(val, r.oldKey)
			val[r.newKey] = r.elem
		}
		return val, total
	case []any:
		total := 0
		for i, elem := range val {
			newElem, n := m.walk(elem, vault)
			if n > 0 {
				val[i] = newElem
				total += n
			}
		}
		return val, total
	default:
		return v, 0
	}
}
