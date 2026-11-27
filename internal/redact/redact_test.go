package redact

import (
	"fmt"
	"strings"
	"testing"
)

func TestAllRegexCompile(t *testing.T) {
	n := MustCompileAll()
	if n < 30 {
		t.Fatalf("expected at least 30 compiled lazy regexes, got %d", n)
	}
}

func TestMaskWithCommonSecretsAndPII(t *testing.T) {
	opts := Options{
		Secrets:  true,
		Personal: true,
	}

	makeVault := func() (func(string, string) string, map[string]string) {
		seq := 0
		tokToVal := make(map[string]string)
		valToTok := make(map[string]string)
		put := func(_ string, v string) string {
			if tok, ok := valToTok[v]; ok {
				return tok
			}
			seq++
			tok := fmt.Sprintf("{{REDACTED_%d}}", seq)
			valToTok[v] = tok
			tokToVal[tok] = v
			return tok
		}
		return put, tokToVal
	}

	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{
			name:   "OpenAI API Key",
			input:  "Please debug with key sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF",
			secret: "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789ABCDEF",
		},
		{
			name:   "GitHub PAT",
			input:  "token is ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD here",
			secret: "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD",
		},
		{
			name:   "Bearer Token",
			input:  "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
			secret: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		},
		{
			name:   "PEM Private Key",
			input:  "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n-----END RSA PRIVATE KEY-----",
			secret: "-----BEGIN RSA PRIVATE KEY-----",
		},
		{
			name:   "Email Address",
			input:  "Contact alice.chen@acme-corp.com for details.",
			secret: "alice.chen@acme-corp.com",
		},
		{
			name:   "CN Mobile Phone",
			input:  "我的手机号是 13812345678 请联系我",
			secret: "13812345678",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			put, tokToVal := makeVault()
			masked, count := MaskWith(tc.input, opts, put)
			if count == 0 {
				t.Fatalf("expected secret to be masked in %q, got count=0", tc.input)
			}
			if strings.Contains(masked, tc.secret) {
				t.Fatalf("masked text still contains secret %q: %q", tc.secret, masked)
			}
			// Verify round-trip restoration
			restored := masked
			for tok, raw := range tokToVal {
				restored = strings.ReplaceAll(restored, tok, raw)
			}
			if restored != tc.input {
				t.Fatalf("restored mismatch:\ngot:  %q\nwant: %q", restored, tc.input)
			}
		})
	}
}

func TestMaskWithAllowAndCustomRules(t *testing.T) {
	rules, err := CheckRules([]Rule{
		{Kind: "CORP_ID", Regex: `CORP-[0-9]{6}`},
	})
	if err != nil {
		t.Fatalf("CheckRules failed: %v", err)
	}

	opts := Options{
		Secrets:  true,
		Personal: true,
		Allow:    []string{"safe@acme-corp.com"},
		Words:    []string{"ProjectApollo"},
		Rules:    rules,
	}

	input := "safe@acme-corp.com and secret@acme-corp.com work on ProjectApollo with CORP-987654"
	seq := 0
	masked, count := MaskWith(input, opts, func(_, _ string) string {
		seq++
		return fmt.Sprintf("{{REDACTED_%d}}", seq)
	})
	if count != 3 {
		t.Fatalf("expected 3 masked items, got %d: %q", count, masked)
	}
	if !strings.Contains(masked, "safe@acme-corp.com") {
		t.Fatalf("allowlisted email should not be masked: %q", masked)
	}
	if strings.Contains(masked, "secret@acme-corp.com") || strings.Contains(masked, "ProjectApollo") || strings.Contains(masked, "CORP-987654") {
		t.Fatalf("expected sensitive items to be masked: %q", masked)
	}
}
