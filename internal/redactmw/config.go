package redactmw

import (
	"os"
	"strconv"
	"strings"

	"github.com/paopaoandlingyia/PrismCat/internal/redact"
)

const (
	// DefaultMaxBodyBytes limits the maximum JSON request body buffered for masking (10 MiB).
	DefaultMaxBodyBytes int64 = 10 << 20
)

// Config controls the redaction HTTP middleware.
type Config struct {
	Enabled      bool
	Secrets      bool
	Personal     bool
	Words        []string
	WordsAnyCase bool
	WordsWhole   bool
	Allow        []string
	Rules        []redact.Rule
	MaxBodyBytes int64
}

// DefaultConfig returns the default (disabled) middleware configuration.
func DefaultConfig() Config {
	return Config{
		Enabled:      false,
		Secrets:      true,
		Personal:     true,
		MaxBodyBytes: DefaultMaxBodyBytes,
	}
}

// LoadFromEnv loads middleware configuration from environment variables.
// Redaction is disabled by default unless PRISMCAT_REDACT_ENABLED is true/1.
func LoadFromEnv() Config {
	cfg := DefaultConfig()

	cfg.Enabled = parseEnvBool("PRISMCAT_REDACT_ENABLED", false)
	cfg.Secrets = parseEnvBool("PRISMCAT_REDACT_SECRETS", true)
	cfg.Personal = parseEnvBool("PRISMCAT_REDACT_PERSONAL", true)
	cfg.WordsAnyCase = parseEnvBool("PRISMCAT_REDACT_WORDS_ANY_CASE", false)
	cfg.WordsWhole = parseEnvBool("PRISMCAT_REDACT_WORDS_WHOLE", false)

	if raw := strings.TrimSpace(os.Getenv("PRISMCAT_REDACT_ALLOW")); raw != "" {
		cfg.Allow = splitCSV(raw)
	}
	if raw := strings.TrimSpace(os.Getenv("PRISMCAT_REDACT_WORDS")); raw != "" {
		cfg.Words = splitCSV(raw)
	}
	if raw := strings.TrimSpace(os.Getenv("PRISMCAT_REDACT_MAX_BODY_BYTES")); raw != "" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
			cfg.MaxBodyBytes = n
		}
	}

	return cfg
}

func (c Config) normalized() Config {
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = DefaultMaxBodyBytes
	}
	return c
}

func parseEnvBool(key string, fallback bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok {
		return fallback
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
