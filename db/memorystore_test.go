package db

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/letsencrypt/pebble/v2/core"
)

func newKey(t *testing.T) *jose.JSONWebKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &jose.JSONWebKey{Key: k.Public()}
}

// ChangeAccountKey to a key another account holds returns an error the key rollover
// handler can match with errors.As, naming that account, and leaves the key unchanged.
func TestChangeAccountKeyToAKeyInUse(t *testing.T) {
	m := NewMemoryStore()
	a := &core.Account{Key: newKey(t)}
	b := &core.Account{Key: newKey(t)}
	for _, acct := range []*core.Account{a, b} {
		if _, err := m.AddAccount(acct); err != nil {
			t.Fatal(err)
		}
	}
	old := a.Key
	err := m.ChangeAccountKey(a, b.Key)
	var existing *ExistingAccountError
	if !errors.As(err, &existing) {
		t.Fatalf("errors.As(%v, *ExistingAccountError) = false", err)
	}
	if existing.MatchingAccount.ID != b.ID {
		t.Errorf("MatchingAccount.ID = %q, want %q", existing.MatchingAccount.ID, b.ID)
	}
	if a.Key != old {
		t.Error("the account's key changed")
	}
}
