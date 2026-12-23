// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/sourcegateway/sourcegateway/internal/config"
)

// testIssuer is an HTTPS OIDC issuer whose signing key tests control.
type testIssuer struct {
	server *httptest.Server
	key    jwk.Key
	caFile string
	// published, when set, replaces key in the JWKS; down fails every request.
	mu        sync.Mutex
	published jwk.Key
	down      atomic.Bool
	// algorithms, when set, is advertised as id_token_signing_alg_values_supported.
	algorithms []string
	// omitKeyAlgorithm publishes the key without "alg", which JWKS entries may do.
	omitKeyAlgorithm bool
}

// newTestIssuer serves discovery and a JWKS for one RSA key with kid "k1".
func newTestIssuer(t *testing.T) *testIssuer {
	t.Helper()
	issuer := &testIssuer{key: newSigningKey(t, "k1")}
	mux := http.NewServeMux()
	issuer.server = httptest.NewTLSServer(mux)
	t.Cleanup(issuer.server.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(response http.ResponseWriter, _ *http.Request) {
		if issuer.down.Load() {
			response.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		document := map[string]any{"issuer": issuer.server.URL, "jwks_uri": issuer.server.URL + "/keys"}
		if issuer.algorithms != nil {
			document["id_token_signing_alg_values_supported"] = issuer.algorithms
		}
		_ = json.NewEncoder(response).Encode(document)
	})
	mux.HandleFunc("/keys", func(response http.ResponseWriter, _ *http.Request) {
		if issuer.down.Load() {
			response.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		issuer.mu.Lock()
		key := issuer.key
		if issuer.published != nil {
			key = issuer.published
		}
		issuer.mu.Unlock()
		public, _ := key.PublicKey()
		if issuer.omitKeyAlgorithm {
			_ = public.Remove(jwk.AlgorithmKey)
		}
		set := jwk.NewSet()
		_ = set.AddKey(public)
		_ = json.NewEncoder(response).Encode(set)
	})
	issuer.caFile = filepath.Join(t.TempDir(), "ca.crt")
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.server.Certificate().Raw})
	if err := os.WriteFile(issuer.caFile, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	return issuer
}

// newSigningKey creates an RS256 private key with a key ID.
func newSigningKey(t *testing.T, keyID string) jwk.Key {
	t.Helper()
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.Import[jwk.Key](raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(key.Set(jwk.KeyIDKey, keyID), key.Set(jwk.AlgorithmKey, jwa.RS256())); err != nil {
		t.Fatal(err)
	}
	return key
}

// token signs claims with key, starting from valid defaults for issuer.
func (i *testIssuer) token(t *testing.T, key jwk.Key, change func(*jwt.Builder)) string {
	t.Helper()
	builder := jwt.NewBuilder().Issuer(i.server.URL).Audience([]string{"sourcegateway"}).Subject("user-1").
		Expiration(time.Now().Add(time.Minute)).Claim("email", "alice@example.com").Claim("groups", []string{"developers", "admins"})
	if change != nil {
		change(builder)
	}
	built, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jwt.Sign(built, jwt.WithKey(jwa.RS256(), key))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

// TestOIDCVerifierValidatesIDTokens covers accepted claims and each rejected boundary.
func TestOIDCVerifierValidatesIDTokens(t *testing.T) {
	issuer := newTestIssuer(t)
	verifier, err := NewOIDCVerifier(config.OIDC{IssuerURL: issuer.server.URL, ClientID: "sourcegateway", UsernameClaim: "email", GroupsClaim: "groups", CAFile: issuer.caFile})
	if err != nil {
		t.Fatal(err)
	}
	valid := issuer.token(t, issuer.key, nil)
	if tokenIssuer(valid) != issuer.server.URL {
		t.Fatalf("tokenIssuer() = %q", tokenIssuer(valid))
	}
	identity, err := verifier.Verify(t.Context(), valid)
	want := Identity{Issuer: issuer.server.URL, Username: "alice@example.com", Subject: "user-1", Groups: []string{"developers", "admins"}}
	if err != nil || !reflect.DeepEqual(identity, want) || !identity.IsUser() {
		t.Fatalf("Verify() = %#v, %v", identity, err)
	}
	for name, token := range map[string]string{
		"wrong audience":   issuer.token(t, issuer.key, func(builder *jwt.Builder) { builder.Audience([]string{"other"}) }),
		"expired":          issuer.token(t, issuer.key, func(builder *jwt.Builder) { builder.Expiration(time.Now().Add(-time.Hour)) }),
		"wrong issuer":     issuer.token(t, issuer.key, func(builder *jwt.Builder) { builder.Issuer("https://elsewhere.example") }),
		"forged key":       issuer.token(t, newSigningKey(t, "k1"), nil),
		"unknown key":      issuer.token(t, newSigningKey(t, "k2"), nil),
		"groups type":      issuer.token(t, issuer.key, func(builder *jwt.Builder) { builder.Claim("groups", 42) }),
		"email unverified": issuer.token(t, issuer.key, func(builder *jwt.Builder) { builder.Claim("email_verified", false) }),
	} {
		if _, err := verifier.Verify(t.Context(), token); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Verify() = %v; want ErrInvalid", name, err)
		}
	}
	for name, test := range map[string]struct {
		claims func(*jwt.Builder)
		groups []string
	}{
		"single group string": {func(builder *jwt.Builder) { builder.Claim("groups", "admins") }, []string{"admins"}},
		"null groups":         {func(builder *jwt.Builder) { builder.Claim("groups", nil) }, nil},
		"email verified":      {func(builder *jwt.Builder) { builder.Claim("email_verified", true) }, []string{"developers", "admins"}},
	} {
		identity, err := verifier.Verify(t.Context(), issuer.token(t, issuer.key, test.claims))
		if err != nil || !reflect.DeepEqual(identity.Groups, test.groups) {
			t.Errorf("%s: Verify() = %#v, %v; want groups %v", name, identity, err, test.groups)
		}
	}
}

// TestMiddlewareAcceptsOIDCOnEveryRoute checks that OIDC users can use Git, S3,
// and registry routes with Bearer or Basic credentials, and that every route
// challenges unauthenticated clients so Git credential helpers are consulted.
func TestMiddlewareAcceptsOIDCOnEveryRoute(t *testing.T) {
	issuer := newTestIssuer(t)
	verifier, err := NewOIDCVerifier(config.OIDC{IssuerURL: issuer.server.URL, ClientID: "sourcegateway", UsernameClaim: "email", GroupsClaim: "groups", CAFile: issuer.caFile})
	if err != nil {
		t.Fatal(err)
	}
	authenticator := New(&fakeReviewer{review: nil}, "sourcegateway.dev", verifier)
	handler := authenticator.Middleware(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		identity, _ := IdentityFromContext(request.Context())
		_, _ = response.Write([]byte(identity.Username))
	}))
	token := issuer.token(t, issuer.key, nil)
	for _, test := range []struct {
		name, path string
		basic      bool
		status     int
	}{
		{name: "registry bearer", path: "/v2/agents/images/apps/hello/tags/list", status: http.StatusOK},
		{name: "registry basic", path: "/v2/", basic: true, status: http.StatusOK},
		{name: "git bearer", path: "/git/agents/application.git/info/refs", status: http.StatusOK},
		{name: "git basic", path: "/git/agents/application.git/info/refs", basic: true, status: http.StatusOK},
		{name: "s3 bearer", path: "/bucket/key", status: http.StatusOK},
	} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		if test.basic {
			request.SetBasicAuth("alice", token)
		} else {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status || response.Body.String() != "alice@example.com" {
			t.Errorf("%s: status = %d user %q; want %d alice@example.com", test.name, response.Code, response.Body.String(), test.status)
		}
	}
	for _, path := range []string{"/v2/", "/git/agents/application.git/info/refs", "/bucket/key"} {
		unauthenticated := httptest.NewRecorder()
		handler.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, path, nil))
		if unauthenticated.Code != http.StatusUnauthorized || unauthenticated.Header().Get("WWW-Authenticate") != `Basic realm="Source Gateway"` {
			t.Errorf("unauthenticated %s = %d %q; want a Basic challenge", path, unauthenticated.Code, unauthenticated.Header().Get("WWW-Authenticate"))
		}
	}
}

// TestOIDCVerifierPinsSigningAlgorithms fails if the verifier lets key material
// or the token pick the algorithm: tokens must use an asymmetric algorithm the
// issuer advertises.
func TestOIDCVerifierPinsSigningAlgorithms(t *testing.T) {
	sign := func(t *testing.T, issuer *testIssuer, algorithm jwa.SignatureAlgorithm, key any) string {
		t.Helper()
		headers := jws.NewHeaders()
		if err := headers.Set(jws.KeyIDKey, "k1"); err != nil {
			t.Fatal(err)
		}
		built, err := jwt.NewBuilder().Issuer(issuer.server.URL).Audience([]string{"sourcegateway"}).Subject("user-1").
			Expiration(time.Now().Add(time.Minute)).Claim("email", "alice@example.com").Build()
		if err != nil {
			t.Fatal(err)
		}
		signed, err := jwt.Sign(built, jwt.WithKey(algorithm, key, jws.WithProtectedHeaders(headers)))
		if err != nil {
			t.Fatal(err)
		}
		return string(signed)
	}
	for _, test := range []struct {
		name       string
		advertised []string
		omitAlg    bool
		token      func(*testing.T, *testIssuer) string
		want       error
	}{
		{name: "advertised RS256", advertised: []string{"RS256"}, token: func(t *testing.T, issuer *testIssuer) string { return issuer.token(t, issuer.key, nil) }},
		{name: "RS256 not advertised", advertised: []string{"ES256"}, want: ErrInvalid},
		{name: "unadvertised algorithm for a key without alg", advertised: []string{"RS256"}, omitAlg: true, token: func(t *testing.T, issuer *testIssuer) string {
			// An RSA key without "alg" also verifies PS256; only the issuer's advertisement may allow it.
			return sign(t, issuer, jwa.PS256(), issuer.key)
		}, want: ErrInvalid},
		{name: "advertised algorithm for a key without alg", advertised: []string{"PS256"}, omitAlg: true, token: func(t *testing.T, issuer *testIssuer) string {
			return sign(t, issuer, jwa.PS256(), issuer.key)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			issuer := newTestIssuer(t)
			issuer.algorithms, issuer.omitKeyAlgorithm = test.advertised, test.omitAlg
			verifier, err := NewOIDCVerifier(config.OIDC{IssuerURL: issuer.server.URL, ClientID: "sourcegateway", UsernameClaim: "email", GroupsClaim: "groups", CAFile: issuer.caFile})
			if err != nil {
				t.Fatal(err)
			}
			token := issuer.token(t, issuer.key, nil)
			if test.token != nil {
				token = test.token(t, issuer)
			}
			_, err = verifier.Verify(t.Context(), token)
			if test.want == nil && err != nil || test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("Verify() = %v; want %v", err, test.want)
			}
		})
	}
}

// TestOIDCVerifierRefreshesKeys fails if rotated keys are not picked up, if a
// short issuer outage locks every user out, or if keys are trusted forever.
func TestOIDCVerifierRefreshesKeys(t *testing.T) {
	issuer := newTestIssuer(t)
	verifier, err := NewOIDCVerifier(config.OIDC{IssuerURL: issuer.server.URL, ClientID: "sourcegateway", UsernameClaim: "email", GroupsClaim: "groups", CAFile: issuer.caFile})
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	verifier.now = func() time.Time { return clock }
	longLived := func(builder *jwt.Builder) { builder.Expiration(time.Now().Add(3 * time.Hour)) }
	verify := func(key jwk.Key) error {
		_, err := verifier.Verify(t.Context(), issuer.token(t, key, longLived))
		return err
	}
	if err := verify(issuer.key); err != nil {
		t.Fatal(err)
	}
	rotated := newSigningKey(t, "k2")
	issuer.mu.Lock()
	issuer.published = rotated
	issuer.mu.Unlock()
	clock = clock.Add(oidcRefreshInterval)
	if err := verify(rotated); err != nil {
		t.Fatalf("token signed with a rotated key = %v; want accepted", err)
	}
	issuer.down.Store(true)
	clock = clock.Add(oidcKeyLifetime + time.Minute)
	if err := verify(rotated); err != nil {
		t.Fatalf("during a short issuer outage = %v; want cached keys accepted", err)
	}
	clock = clock.Add(oidcStaleKeyLimit)
	if err := verify(rotated); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("after the stale key limit = %v; want ErrUnavailable", err)
	}
}

// TestAuthenticatorRoutesTokensToTheirIssuer fails if a token is checked
// against another configured issuer's keys or reports the wrong issuer.
func TestAuthenticatorRoutesTokensToTheirIssuer(t *testing.T) {
	old, current := newTestIssuer(t), newTestIssuer(t)
	var verifiers []*OIDCVerifier
	for _, issuer := range []*testIssuer{old, current} {
		verifier, err := NewOIDCVerifier(config.OIDC{IssuerURL: issuer.server.URL, ClientID: "sourcegateway", UsernameClaim: "email", GroupsClaim: "groups", CAFile: issuer.caFile})
		if err != nil {
			t.Fatal(err)
		}
		verifiers = append(verifiers, verifier)
	}
	authenticator := New(&fakeReviewer{err: errors.New("not a ServiceAccount token")}, "sourcegateway.dev", verifiers...)
	for _, issuer := range []*testIssuer{old, current} {
		identity, err := authenticator.Authenticate(t.Context(), issuer.token(t, issuer.key, nil))
		if err != nil || identity.Issuer != issuer.server.URL || identity.Principal() != "user:"+issuer.server.URL+"#user-1" {
			t.Fatalf("Authenticate() = %+v, %v; want issuer %s", identity, err, issuer.server.URL)
		}
	}
	// Both test keys use kid "k1", so only issuer routing tells them apart.
	crossed := old.token(t, current.key, nil)
	if _, err := authenticator.Authenticate(t.Context(), crossed); !errors.Is(err, ErrInvalid) {
		t.Fatalf("token claiming one issuer but signed by another = %v; want ErrInvalid", err)
	}
}
