package wfe

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/letsencrypt/pebble/v2/acme"
	"github.com/letsencrypt/pebble/v2/core"
	"github.com/letsencrypt/pebble/v2/db"
)

func TestNewAccountRejectsUnsupportedSignatureAlgorithm(t *testing.T) {
	t.Parallel()

	wfe := &WebFrontEndImpl{
		log:   log.New(io.Discard, "", 0),
		nonce: newNonceMap(),
	}
	protected := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"unsupported"}`))
	body := `{"protected":"` + protected + `","payload":"","signature":"AA"}`
	req := httptest.NewRequest(http.MethodPost, newAccountPath, strings.NewReader(body))
	req.Header.Set("Content-Type", expectedJWSContentType)
	req.Header.Set("User-Agent", "pebble-test")
	recorder := httptest.NewRecorder()

	wfe.Handler().ServeHTTP(recorder, req)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("response status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
	var problem acme.ProblemDetails
	if err := json.Unmarshal(recorder.Body.Bytes(), &problem); err != nil {
		t.Fatalf("unmarshaling problem response: %v", err)
	}
	if problem.Type != "urn:ietf:params:acme:error:badSignatureAlgorithm" {
		t.Errorf("problem type = %q, want badSignatureAlgorithm (detail: %q)",
			problem.Type, problem.Detail)
	}
	wantAlgorithms := []string{
		"ES256", "ES384", "ES512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "RS256",
	}
	if !reflect.DeepEqual(problem.Algorithms, wantAlgorithms) {
		t.Errorf("algorithms = %q, want %q", problem.Algorithms, wantAlgorithms)
	}
}

func TestMakeAuthorizationsReusePercent(t *testing.T) {
	t.Parallel()

	ident := acme.Identifier{Type: acme.IdentifierDNS, Value: "example.com"}

	tests := []struct {
		name       string
		percent    int
		wantReused bool
	}{
		{name: "0 percent never reuses", percent: 0, wantReused: false},
		{name: "100 percent always reuses", percent: 100, wantReused: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := db.NewMemoryStore()
			wfe := &WebFrontEndImpl{
				log:               log.New(io.Discard, "", 0),
				db:                store,
				authzReusePercent: tc.percent,
			}
			valid := &core.Authorization{
				ID:          "valid-authz",
				ExpiresDate: time.Now().Add(time.Hour),
				Order:       &core.Order{AccountID: "acct"},
				Authorization: acme.Authorization{
					Status:     acme.StatusValid,
					Identifier: ident,
				},
			}
			if _, err := store.AddAuthorization(valid); err != nil {
				t.Fatalf("adding valid authorization: %v", err)
			}
			req := httptest.NewRequest(http.MethodPost, newOrderPath, nil)

			// Before the fix, a configured 0 reused the valid authorization on
			// about 1 in 100 orders, so 2000 orders make a false pass unlikely.
			for i := range 2000 {
				order := &core.Order{
					AccountID: "acct",
					Order:     acme.Order{Identifiers: []acme.Identifier{ident}},
				}
				if err := wfe.makeAuthorizations(order, req); err != nil {
					t.Fatalf("makeAuthorizations: %v", err)
				}
				reused := order.AuthorizationObjects[0] == valid
				if reused != tc.wantReused {
					t.Fatalf("order %d: reused the valid authorization = %t, want %t",
						i, reused, tc.wantReused)
				}
			}
		})
	}
}
