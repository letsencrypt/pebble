package va

import (
	"encoding/json"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/miekg/dns"

	"github.com/letsencrypt/pebble/v2/acme"
	"github.com/letsencrypt/pebble/v2/core"
	"github.com/letsencrypt/pebble/v2/db"
)

func TestAuthzRace(_ *testing.T) {
	// Exercises a specific (fixed) race condition:
	// WARNING: DATA RACE
	// Read at 0x00c00040cde8 by goroutine 55:
	//  github.com/letsencrypt/pebble/db.(*MemoryStore).FindValidAuthorization()
	//      /tank/tank/src/pebble/db/memorystore.go:263 +0x18e
	//  github.com/letsencrypt/pebble/wfe.(*WebFrontEndImpl).makeAuthorizations()
	//      /tank/tank/src/pebble/wfe/wfe.go:1503 +0x2cf
	// ...
	// Previous write at 0x00c00040cde8 by goroutine 76:
	//  github.com/letsencrypt/pebble/va.VAImpl.setAuthzValid()
	//      /tank/tank/src/pebble/va/va.go:196 +0x2a6
	//  github.com/letsencrypt/pebble/va.VAImpl.process()
	//      /tank/tank/src/pebble/va/va.go:264 +0x83b

	// VAImpl.setAuthzInvalid updates authz.Status
	// MemoryStore.FindValidAuthorization searches and tests authz.Status

	// This whole test can be removed if/when the MemoryStore becomes 100% by value
	ms := db.NewMemoryStore()
	va := New(log.New(os.Stdout, "Pebble/TestRace", log.LstdFlags), 14000, 15000, false, "", ms)

	authz := &core.Authorization{
		ID: "auth-id",
	}

	_, err := ms.AddAuthorization(authz)
	if err != nil {
		panic("")
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		ms.FindValidAuthorization("", acme.Identifier{})
		wg.Done()
	}()
	va.setAuthzInvalid(authz, &core.Challenge{}, nil)
	wg.Wait()
}

func TestValidateDNSPersist01(t *testing.T) {
	t.Parallel()

	const (
		domain     = "example.com"
		txtName    = "_validation-persist.example.com"
		accountURL = "https://ca.example/acct/123"
		hashalg    = "sha-256"
		jwkJSON    = `{
			"kty": "RSA",
			"n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
			"e": "AQAB",
			"alg": "RS256",
			"kid": "2011-04-29"
			}` // example jwk to get thumbprint
		perDomainHash = "unauthorizedsha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw"
		globalaccHash = "sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug"
		validdigest   = "authority.example; accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw"

		// errer type helper
		errNS                = "urn:ietf:params:acme:error:"
		malformedErr         = errNS + "malformed"
		incorrectResponseErr = errNS + "incorrectResponse"
		unauthorizedErr      = errNS + "unauthorized"
	)
	challIssuerNames := []string{"authority.example"}

	testCases := []struct {
		name               string
		challIssuerNames   []string
		targetdomain       string
		challTXTRecords    []string
		challWildcard      bool
		challAncestor      string
		AncestorTXTRecords []string
		expectErr          bool
		expectErrType      string
		expectDetailSubstr string
	}{
		// Success test cases:
		{
			name: "using per domain accountdigest succeeds",
			challTXTRecords: []string{
				"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw",
			},
		},
		{
			name: "opt out of the domain-correlation mitigation, set domain as '*', should succeed",
			challTXTRecords: []string{
				"authority.example;accountdigest=sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
			},
		},
		{
			name: "using sha3-256 for accountdigest, but key thumbprint still need to be sha-256",
			challTXTRecords: []string{
				"authority.example;accountdigest=sha3-256/sDsI2tmNNk0xwo0LLJbtVc0U4FIgVkPHAflH9BWn7Sw",
			},
		},
		{
			name: "matching malformed and matching valid record succeeds",
			challTXTRecords: []string{
				"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;accountdigset=https://ca.example/acct/456",
				"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw",
			},
		},
		{
			name: "matching unauthorized and matching valid record succeeds",
			challTXTRecords: []string{
				"authority.example;accountdigest=sha-256/zzxg1q8weolUW0MY9l2vPgqRC9-DzN-2MZvUM2LYiH0",
				"authority.example;accountdigest=sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug",
			},
		},
		{
			name: "unknown tag with empty value succeeds",
			challTXTRecords: []string{
				"authority.example;accountdigest=sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug;foo=",
			},
		},
		{
			name: "unknown tags are ignored",
			challTXTRecords: []string{
				"authority.example;accountdigest=sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug;bad tag=value;\nweird=\\x01337",
			},
		},
		{
			name: "all known fields with heavy whitespace succeeds",
			challTXTRecords: []string{
				"   authority.example   ;   accountdigest        =      sha-256/NpDnSwUthQK8zCgFdefYxAdAVPnygMLbs9US6oO-5ug   ;   policy   =   wildcard   ;   persistUntil   =   4102444800   ",
			},
		},
		{
			name:            "wildcard accepts case-insensitive policy value",
			challTXTRecords: []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;policy=wIlDcArD"},
			challWildcard:   true,
		},
		{
			name:            "wildcard accepts case-insensitive policy tag",
			challTXTRecords: []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;pOlIcY=wildcard"},
			challWildcard:   true,
		},
		{
			name:         "using ancesterdomain, should check at ancester for validation",
			targetdomain: "test.example.com",
			challTXTRecords: []string{
				"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw; policy=wildcard",
			},
		},
		// Failure test cases:
		{
			name:               "only matching malformed record returns malformed",
			challTXTRecords:    []string{"authority.example;  accountdigest=md5/aVZHvTGjZszzz8zpg2P1Fg;  accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `duplicate parameter`,
		},
		{
			name:               "no txt records found returns incorrectResponse",
			challTXTRecords:    []string{},
			expectErr:          true,
			expectErrType:      unauthorizedErr,
			expectDetailSubstr: `No TXT records found for DNS-PERSIST-01 challenge`,
		},
		{
			name:               "only matching unauthorized record returns incorrectResponse",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/0000000000000000000000000000000000000000000"},
			expectErr:          true,
			expectErrType:      incorrectResponseErr,
			expectDetailSubstr: `accountdigest mismatch`,
		},
		{
			name:               "using unsupported hash algorithm is malformed",
			challTXTRecords:    []string{"authority.example;accountdigest=someotherhash/0000000000000000"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `unsupported hash`,
		},
		{
			name:               "raw accounturi parameter is malformed",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;accounturi=https://ca.example/acct/456"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `raw accountURI`,
		},
		{
			name:               "non-matching malformed record is ignored",
			challTXTRecords:    []string{"other.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;accounturi=https://ca.example/acct/456"},
			expectErr:          true,
			expectErrType:      unauthorizedErr,
			expectDetailSubstr: `No valid TXT record found`,
		},
		{
			name:               "non-matching issuer-domain-name record is ignored",
			challTXTRecords:    []string{"other.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw"},
			expectErr:          true,
			expectErrType:      unauthorizedErr,
			expectDetailSubstr: `No valid TXT record found`,
		},
		{
			name:               "missing equals is malformed",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;invalidparam"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `malformed parameter "invalidparam" should be tag=value pair`,
		},
		{
			name:               "empty tag is malformed",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;=abc"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `malformed parameter "=abc", empty tag`,
		},
		{
			name:               "empty accountdigest value is malformed",
			challTXTRecords:    []string{"authority.example;accountdigest="},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `empty value provided for mandatory accountdigest`,
		},
		{
			name:               "invalid value character is malformed",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;policy=wild card"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `malformed value "wild card" for tag "policy"`,
		},
		{
			name:               "persistUntil non unix timestamp is malformed",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;persistUntil=not-a-unix-timestamp"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `malformed persistUntil timestamp "not-a-unix-timestamp"`,
		},
		{
			name:               "duplicate unknown parameter is malformed",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;foo=bar;foo=baz"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `duplicate parameter "foo"`,
		},
		{
			name:               "duplicate parameter is case-insensitive",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw; foo=a; Foo=B"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `duplicate parameter "Foo"`,
		},
		{
			name:               "missing issuer-domain-name record is ignored",
			challTXTRecords:    []string{";accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw"},
			expectErr:          true,
			expectErrType:      unauthorizedErr,
			expectDetailSubstr: `No valid TXT record found`,
		},
		{
			name:               "wildcard policy mismatch returns incorrectResponse",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;policy=notwildcard"},
			challWildcard:      true,
			expectErr:          true,
			expectErrType:      incorrectResponseErr,
			expectDetailSubstr: `policy mismatch: required "wildcard", got`,
		},
		{
			name:               "matching record missing accountdigest returns malformed",
			challTXTRecords:    []string{"authority.example;policy=wildcard"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `missing mandatory accountdigest parameter`,
		},
		{
			name:               "empty persistUntil returns malformed",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;persistUntil="},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `malformed persistUntil timestamp`,
		},
		{
			name:               "trailing semicolon in matching record returns malformed",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `empty parameter or trailing semicolon provided`,
		},
		{
			name:               "expired persistUntil returns incurrectresponse",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;persistUntil=1"},
			expectErr:          true,
			expectErrType:      incorrectResponseErr,
			expectDetailSubstr: `validation time`,
		},
		{
			name:               "negative persistUntil returns malformed",
			challTXTRecords:    []string{"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw;persistUntil=-1"},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: `malformed persistUntil`,
		},
		{
			name:         "if ancesterDomain was used hash but using leaf domain for accounthash",
			targetdomain: "foo.example.com",
			challTXTRecords: []string{
				"authority.example;accountdigest=sha-256/qZCXuUCEYvBBpHpYkXXqyfqmyXL5ELhsitU4BAj0hyk; policy=wildcard",
			},
			expectErr:          true,
			expectErrType:      incorrectResponseErr,
			expectDetailSubstr: "accountdigest mismatch",
		},
		{
			name:         "user trying to use non-parent for ancesterDomain",
			targetdomain: "realexample.com", // exmaple.com is prefix but not real parent domain
			challTXTRecords: []string{
				"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw; policy=wildcard",
			},
			expectErr:          true,
			expectErrType:      malformedErr,
			expectDetailSubstr: "not subdomain of",
		},
		{
			name:          "wlidcard policy required using ancesterdomain even if auth itself isn't wildcard",
			targetdomain:  "test.example.com",
			challWildcard: false,
			challTXTRecords: []string{
				"authority.example;accountdigest=sha-256/5SQm7n6tPh2-PlLbCKGnViTXX5z19SCN4cPGQHSk-kw",
			},
			expectErr:          true,
			expectErrType:      incorrectResponseErr,
			expectDetailSubstr: "wildcard",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			targetdomain := domain
			ancestor := ""
			if tc.targetdomain != "" {
				targetdomain = tc.targetdomain
				ancestor = domain
			}

			addr, shutdown := startMockTXTDNSServer(t, map[string][]string{
				txtName: tc.challTXTRecords,
			})
			t.Cleanup(shutdown)

			va := VAImpl{
				customResolverAddr: addr,
				dnsClient:          new(dns.Client),
			}

			task := &vaTask{
				Identifier: acme.Identifier{
					Type:  acme.IdentifierDNS,
					Value: targetdomain,
				},
				Challenge: &core.Challenge{
					Challenge: acme.Challenge{
						Type:              acme.ChallengeDNSPersist01,
						IssuerDomainNames: challIssuerNames,
					},
					AncestorDomain: ancestor,
				},
				AccountURL: accountURL,
				Account: &core.Account{
					Key: &jose.JSONWebKey{},
				},
				Wildcard: tc.challWildcard,
			}

			err := json.Unmarshal([]byte(jwkJSON), task.Account.Key)
			if err != nil {
				t.Fatalf("failed to fill jwk %v", err)
			}

			result := va.validateDNSPersist01(task)
			if !tc.expectErr {
				if result.Error != nil {
					t.Fatalf("expected success, got error: %+v", result.Error)
				}
				return
			}

			if result.Error == nil {
				t.Fatalf("expected error, got success")
			}
			if tc.expectErrType != "" && result.Error.Type != tc.expectErrType {
				t.Fatalf("unexpected ACME error type: got %s, want %s", result.Error.Type, tc.expectErrType)
			}
			if !strings.Contains(result.Error.Detail, tc.expectDetailSubstr) {
				t.Fatalf("unexpected error detail: got %q, want substring %q", result.Error.Detail, tc.expectDetailSubstr)
			}
		})
	}
}

func startMockTXTDNSServer(t *testing.T, records map[string][]string) (string, func()) {
	t.Helper()

	mux := dns.NewServeMux()
	mux.HandleFunc(".", func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Authoritative = true

		for _, q := range req.Question {
			if q.Qtype != dns.TypeTXT {
				continue
			}

			values := records[strings.TrimSuffix(q.Name, ".")]
			for _, value := range values {
				resp.Answer = append(resp.Answer, &dns.TXT{
					Hdr: dns.RR_Header{
						Name:   q.Name,
						Rrtype: dns.TypeTXT,
						Class:  dns.ClassINET,
						Ttl:    60,
					},
					Txt: []string{value},
				})
			}
		}

		_ = w.WriteMsg(resp)
	})

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to bind UDP listener: %v", err)
	}

	server := &dns.Server{
		PacketConn: conn,
		Handler:    mux,
	}

	go func() {
		_ = server.ActivateAndServe()
	}()

	return conn.LocalAddr().String(), func() {
		_ = server.Shutdown()
		_ = conn.Close()
	}
}
