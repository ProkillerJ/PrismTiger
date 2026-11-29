package redactmw

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// Vault stores per-request mappings between original sensitive values and
// their generated placeholders ({{REDACTED_<nonce>_1}}, {{REDACTED_<nonce>_2}}, ...).
// A Vault must never be shared across independent HTTP requests.
type Vault struct {
	mu         sync.RWMutex
	nonce      string
	valToToken map[string]string
	tokenToVal map[string]string
	seq        uint64
}

// NewVault creates an empty request-scoped Vault with a random per-request nonce
// so placeholder tokens are unpredictable across requests.
func NewVault() *Vault {
	var raw [4]byte
	var nonce string
	if _, err := rand.Read(raw[:]); err == nil {
		nonce = hex.EncodeToString(raw[:])
	} else {
		nonce = fmt.Sprintf("%08x", uint32(time.Now().UnixNano()))
	}
	return &Vault{
		nonce:      nonce,
		valToToken: make(map[string]string),
		tokenToVal: make(map[string]string),
	}
}

// Put returns the placeholder for raw, allocating a new sequential placeholder
// with the request's random nonce if raw has not been seen in this request yet.
func (v *Vault) Put(_ string, raw string) string {
	v.mu.Lock()
	defer v.mu.Unlock()

	if tok, ok := v.valToToken[raw]; ok {
		return tok
	}
	v.seq++
	tok := fmt.Sprintf("{{REDACTED_%s_%d}}", v.nonce, v.seq)
	v.valToToken[raw] = tok
	v.tokenToVal[tok] = raw
	return tok
}

// Lookup retrieves the original value for a placeholder token.
func (v *Vault) Lookup(token string) (string, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	raw, ok := v.tokenToVal[token]
	return raw, ok
}

// Len returns the number of distinct sensitive values stored in this Vault.
func (v *Vault) Len() int {
	v.mu.RLock()
	defer v.mu.RUnlock()

	return len(v.tokenToVal)
}
