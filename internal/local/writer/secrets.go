package writer

import (
	"sync"

	"github.com/GreyhavenHQ/greywatch/internal/local/secretscan"
	"github.com/GreyhavenHQ/greywatch/internal/local/store"
)

// Local check for secrets in prompts: an LLM call whose
// request carries a credential gets flag level 2 ("Secret in prompt: …"),
// unless a flag rule already decided. The
// request repeats the whole history, so a secret flags only the first call
// of a conversation that carries it.

// secretFlagLevel is critical (convo flag levels: 1 warning, 2 critical).
const secretFlagLevel = 2

const (
	maxSecretConvs = 4096 // conversations remembered; all are forgotten beyond
	maxSecretsConv = 256  // fingerprints per conversation
)

type secretMemo struct {
	mu   sync.Mutex
	seen map[string]map[[8]byte]bool
}

// check flags d when the request (body, then the tail of a cut body) holds
// a secret not seen before in d's conversation.
func (m *secretMemo) check(d *store.DissectedRow, body, tail []byte) {
	found := secretscan.Find(string(body))
	if len(tail) > 0 {
		found = append(found, secretscan.Find(string(tail))...)
	}
	if len(found) == 0 {
		return
	}
	newOnes := found
	if conv := d.ConversationID; conv != "" {
		newOnes = m.fresh(conv, found)
	}
	if len(newOnes) == 0 {
		return
	}
	d.FlagLevel = secretFlagLevel
	d.FlagRuleLabel = secretscan.Label(newOnes)
}

// fresh returns the findings not seen before in conv and remembers them.
func (m *secretMemo) fresh(conv string, found []secretscan.Finding) []secretscan.Finding {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil || len(m.seen) >= maxSecretConvs {
		m.seen = map[string]map[[8]byte]bool{}
	}
	s := m.seen[conv]
	if s == nil {
		s = map[[8]byte]bool{}
		m.seen[conv] = s
	}
	var out []secretscan.Finding
	for _, f := range found {
		if s[f.Fingerprint] {
			continue
		}
		out = append(out, f)
		if len(s) < maxSecretsConv {
			s[f.Fingerprint] = true
		}
	}
	return out
}
