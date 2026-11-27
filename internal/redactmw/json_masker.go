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

var defaultSkipKeys = map[string]bool{
	"model":             true,
	"role":              true,
	"object":            true,
	"finish_reason":     true,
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
	case map[string]any, []any:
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

func (m *JSONMasker) walk(v any, vault *Vault) (any, int) {
	switch val := v.(type) {
	case string:
		return redact.MaskWith(val, m.opts, vault.Put)
	case map[string]any:
		total := 0
		for k, elem := range val {
			if m.skipKeys[k] {
				continue
			}
			newElem, n := m.walk(elem, vault)
			if n > 0 {
				val[k] = newElem
				total += n
			}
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
