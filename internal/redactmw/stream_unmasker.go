package redactmw

import (
	"bytes"
	"encoding/json"
	"io"
)

const (
	placeholderPrefix = "{{REDACTED_"
	placeholderSuffix = "}}"
	nonceHexLen       = 8
	maxDigitCount     = 19 // max digits in uint64
)

// StreamUnmasker restores {{REDACTED_N}} placeholders on the fly across
// arbitrary chunk boundaries (e.g. SSE streams) using a small sliding-window
// buffer that only holds back a valid incomplete placeholder prefix.
type StreamUnmasker struct {
	dst        io.Writer
	vault      *Vault
	escapeJSON bool
	pending    []byte
}

// NewStreamUnmasker creates a streaming unmasker writing to dst.
func NewStreamUnmasker(dst io.Writer, vault *Vault, escapeJSON bool) *StreamUnmasker {
	return &StreamUnmasker{
		dst:        dst,
		vault:      vault,
		escapeJSON: escapeJSON,
	}
}

// Write processes p, flushing all safe bytes immediately and holding back only
// a trailing incomplete {{REDACTED_... prefix if present.
func (u *StreamUnmasker) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	var data []byte
	if len(u.pending) > 0 {
		data = make([]byte, len(u.pending)+len(p))
		copy(data, u.pending)
		copy(data[len(u.pending):], p)
		u.pending = u.pending[:0]
	} else {
		data = p
	}

	i := 0
	for i < len(data) {
		rel := bytes.IndexByte(data[i:], '{')
		if rel < 0 {
			if _, err := u.dst.Write(data[i:]); err != nil {
				return 0, err
			}
			break
		}
		if rel > 0 {
			if _, err := u.dst.Write(data[i : i+rel]); err != nil {
				return 0, err
			}
			i += rel
		}

		// data[i] == '{'
		matchLen, partial := classifyPlaceholder(data[i:])
		if partial {
			u.pending = append(u.pending[:0], data[i:]...)
			break
		}
		if matchLen > 0 {
			tok := string(data[i : i+matchLen])
			if raw, ok := u.vault.Lookup(tok); ok {
				var out []byte
				if u.escapeJSON {
					out = escapeJSONString(raw)
				} else {
					out = []byte(raw)
				}
				if _, err := u.dst.Write(out); err != nil {
					return 0, err
				}
			} else {
				if _, err := u.dst.Write(data[i : i+matchLen]); err != nil {
					return 0, err
				}
			}
			i += matchLen
			continue
		}

		// Not a valid placeholder prefix: emit the single '{' and advance by 1
		// so sequences like "{{{REDACTED_1}}" can still match at index+1.
		if _, err := u.dst.Write(data[i : i+1]); err != nil {
			return 0, err
		}
		i++
	}

	return len(p), nil
}

// Close flushes any remaining incomplete prefix held in the sliding window
// verbatim so no bytes are ever dropped at EOF.
func (u *StreamUnmasker) Close() error {
	if len(u.pending) == 0 {
		return nil
	}
	rem := u.pending
	u.pending = nil
	_, err := u.dst.Write(rem)
	return err
}

// classifyPlaceholder checks whether rem starts with a complete or partial
// "{{REDACTED_<8hex>_<digits>}}" or legacy "{{REDACTED_<digits>}}" placeholder.
//   - matchLen > 0, partial == false: complete placeholder of length matchLen
//   - matchLen == 0, partial == true: valid incomplete prefix reaching len(rem)
//   - matchLen == 0, partial == false: definitely not a placeholder
func classifyPlaceholder(rem []byte) (matchLen int, partial bool) {
	plen := len(placeholderPrefix)
	limit := min(len(rem), plen)
	for k := 0; k < limit; k++ {
		if rem[k] != placeholderPrefix[k] {
			return 0, false
		}
	}
	if len(rem) < plen {
		return 0, true
	}

	k := plen
	allDigits := true
	allHex := true
	prefixCount := 0
	for k < len(rem) {
		b := rem[k]
		isDigit := b >= '0' && b <= '9'
		isHex := isDigit || (b >= 'a' && b <= 'f')
		if !isHex {
			break
		}
		if !isDigit {
			allDigits = false
		}
		prefixCount++
		if prefixCount > maxDigitCount {
			return 0, false
		}
		if !allDigits && prefixCount > nonceHexLen {
			return 0, false
		}
		k++
	}
	if k == len(rem) {
		if (allHex && prefixCount <= nonceHexLen) || (allDigits && prefixCount <= maxDigitCount) {
			return 0, true
		}
		return 0, false
	}

	if rem[k] == '_' {
		if !allHex || prefixCount != nonceHexLen {
			return 0, false
		}
		k++
		digits := 0
		for k < len(rem) && rem[k] >= '0' && rem[k] <= '9' {
			k++
			digits++
			if digits > maxDigitCount {
				return 0, false
			}
		}
		if k == len(rem) {
			return 0, true
		}
		if digits == 0 {
			return 0, false
		}
	} else if !allDigits || prefixCount == 0 {
		return 0, false
	}

	if rem[k] != '}' {
		return 0, false
	}
	if k+1 == len(rem) {
		return 0, true
	}
	if rem[k+1] != '}' {
		return 0, false
	}
	return k + 2, false
}

// escapeJSONString encodes s as the interior of a JSON string literal (without
// surrounding quotes) and without escaping HTML characters (<, >, &).
func escapeJSONString(s string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	b := buf.Bytes()
	// enc.Encode writes: "<escaped>"\n
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	if len(b) >= 2 && b[0] == '"' && b[len(b)-1] == '"' {
		b = b[1 : len(b)-1]
	}
	return b
}
