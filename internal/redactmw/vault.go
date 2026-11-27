package redactmw

import (
	"fmt"
	"sync"
)

// Vault stores per-request mappings between original sensitive values and
// their generated placeholders ({{REDACTED_1}}, {{REDACTED_2}}, ...).
// A Vault must never be shared across independent HTTP requests.
type Vault struct {
	mu         sync.RWMutex
	valToToken map[string]string
	tokenToVal map[string]string
	seq        uint64
}

// NewVault creates an empty request-scoped Vault.
func NewVault() *Vault {
	return &Vault{
		valToToken: make(map[string]string),
		tokenToVal: make(map[string]string),
	}
}

// Put returns the placeholder for raw, allocating a new sequential placeholder
// if raw has not been seen in this request yet.
func (v *Vault) Put(_ string, raw string) string {
	v.mu.Lock()
	defer v.mu.Unlock()

	if tok, ok := v.valToToken[raw]; ok {
		return tok
	}
	v.seq++
	tok := fmt.Sprintf("{{REDACTED_%d}}", v.seq)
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
