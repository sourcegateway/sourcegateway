// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/sourcegateway/sourcegateway/internal/config"
)

const (
	// oidcKeyLifetime is how long fetched signing keys are used before refetching.
	oidcKeyLifetime = 5 * time.Minute
	// oidcStaleKeyLimit bounds how long keys keep verifying tokens while the
	// issuer is unreachable; signing keys rotate over days, not minutes.
	oidcStaleKeyLimit = time.Hour
	// oidcFetchTimeout bounds one discovery and JWKS fetch.
	oidcFetchTimeout = 10 * time.Second
	// oidcRefreshInterval limits forced refreshes triggered by unknown key IDs.
	oidcRefreshInterval = 10 * time.Second
	// oidcDocumentLimit bounds discovery and JWKS response bodies.
	oidcDocumentLimit = 1 << 20
)

// oidcAlgorithms are the asymmetric algorithms an ID token may be signed
// with, further limited to those the issuer advertises. Symmetric and "none"
// algorithms are never accepted.
var oidcAlgorithms = []jwa.SignatureAlgorithm{
	jwa.RS256(), jwa.RS384(), jwa.RS512(), jwa.PS256(), jwa.PS384(), jwa.PS512(),
	jwa.ES256(), jwa.ES384(), jwa.ES512(), jwa.EdDSA(),
}

// issuerKeys are an issuer's signing keys and the algorithms its tokens may use.
type issuerKeys struct {
	set        jwk.Set
	algorithms []jwa.SignatureAlgorithm
}

// FetchKeys implements jws.KeyProvider. It offers only keys that match the
// token's key ID and only under the algorithm the token names, when that
// algorithm is allowed, so key material never decides the algorithm.
func (k *issuerKeys) FetchKeys(_ context.Context, sink jws.KeySink, signature *jws.Signature, _ *jws.Message) error {
	algorithm, ok := signature.ProtectedHeaders().Algorithm()
	if !ok || !slices.Contains(k.algorithms, algorithm) {
		return errors.New("token signing algorithm is not allowed")
	}
	keyID, _ := signature.ProtectedHeaders().KeyID()
	for index := range k.set.Len() {
		key, ok := k.set.Key(index)
		if !ok {
			break
		}
		if id, _ := key.KeyID(); keyID != "" && id != keyID {
			continue
		}
		if usage, ok := key.KeyUsage(); ok && usage != "" && usage != jwk.ForSignature.String() {
			continue
		}
		if declared, ok := key.Algorithm(); ok && declared.String() != algorithm.String() {
			continue
		}
		sink.Key(algorithm, key)
	}
	return nil
}

// OIDCVerifier validates ID tokens from one configured OpenID Connect issuer.
type OIDCVerifier struct {
	settings config.OIDC
	client   *http.Client
	now      func() time.Time

	mu       sync.Mutex
	keys     *issuerKeys
	fetched  time.Time
	attempt  time.Time
	fetchErr error
	// fetching is closed when the in-flight fetch ends, and nil when idle.
	fetching chan struct{}
}

// NewOIDCVerifier prepares a verifier; discovery happens on first use.
func NewOIDCVerifier(settings config.OIDC) (*OIDCVerifier, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if settings.CAFile != "" {
		certificates, err := os.ReadFile(settings.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read OIDC CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(certificates) {
			return nil, errors.New("OIDC CA file contains no PEM certificates")
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	client := &http.Client{Transport: transport, Timeout: oidcFetchTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("OIDC redirects are not followed")
	}}
	return &OIDCVerifier{settings: settings, client: client, now: time.Now}, nil
}

// tokenIssuer returns the iss claim a JWT asserts, or "" for other tokens.
// The claim is unverified and only selects which validator handles the token.
func tokenIssuer(token string) string {
	parsed, err := jwt.ParseInsecure([]byte(token))
	if err != nil {
		return ""
	}
	issuer, _ := parsed.Issuer()
	return issuer
}

// Verify validates an ID token's signature, issuer, audience, and lifetime and
// returns the user identity its claims describe.
func (v *OIDCVerifier) Verify(ctx context.Context, token string) (Identity, error) {
	keys, err := v.keySet(ctx, false)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	parsed, err := v.parse(token, keys)
	if err != nil && v.unknownKey(token, keys) {
		// Rotated keys appear in the JWKS before tokens use them.
		if keys, err = v.keySet(ctx, true); err != nil {
			return Identity{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		parsed, err = v.parse(token, keys)
	}
	if err != nil {
		return Identity{}, ErrInvalid
	}
	subject, _ := parsed.Subject()
	username, _ := stringClaim(parsed, v.settings.UsernameClaim)
	if subject == "" || username == "" || !emailVerified(parsed, v.settings.UsernameClaim) {
		return Identity{}, ErrInvalid
	}
	groups, err := stringsClaim(parsed, v.settings.GroupsClaim)
	if err != nil {
		return Identity{}, ErrInvalid
	}
	return Identity{Issuer: v.settings.IssuerURL, Username: username, Subject: subject, Groups: groups}, nil
}

// parse verifies a token against keys and validates its standard claims.
func (v *OIDCVerifier) parse(token string, keys *issuerKeys) (jwt.Token, error) {
	return jwt.ParseString(token,
		jwt.WithKeyProvider(keys),
		jwt.WithIssuer(v.settings.IssuerURL), jwt.WithAudience(v.settings.ClientID),
		jwt.WithRequiredClaim("exp"), jwt.WithAcceptableSkew(30*time.Second), jwt.WithClock(jwt.ClockFunc(v.now)),
	)
}

// unknownKey reports whether token names a key ID absent from keys.
func (v *OIDCVerifier) unknownKey(token string, keys *issuerKeys) bool {
	message, err := jws.Parse([]byte(token))
	if err != nil || len(message.Signatures()) != 1 {
		return false
	}
	keyID, ok := message.Signatures()[0].ProtectedHeaders().KeyID()
	if !ok || keyID == "" {
		return false
	}
	_, found := keys.set.LookupKeyID(keyID)
	return !found
}

// keySet returns signing keys, refetching them when they are older than
// oidcKeyLifetime or force asks for keys a token names but the set lacks.
// One caller fetches at a time, without holding the lock and without the
// client's cancellation, so a slow issuer or a disconnecting client cannot
// stall or fail other logins. Others use the cached keys while they are
// within oidcStaleKeyLimit, and otherwise wait for the fetch.
func (v *OIDCVerifier) keySet(ctx context.Context, force bool) (*issuerKeys, error) {
	v.mu.Lock()
	now := v.now()
	usable := v.keys != nil && now.Sub(v.fetched) < oidcStaleKeyLimit
	stale := v.keys == nil || now.Sub(v.fetched) >= oidcKeyLifetime
	// Rate-limit fetches so invalid tokens cannot amplify load on the issuer.
	start := (stale || force) && v.fetching == nil && now.Sub(v.attempt) >= oidcRefreshInterval
	if start {
		v.attempt = now
		v.fetching = make(chan struct{})
	}
	keys, fetching, fetchErr := v.keys, v.fetching, v.fetchErr
	v.mu.Unlock()
	switch {
	case start:
		v.refresh(ctx)
	case fetching != nil && (force || !usable):
		select {
		case <-fetching:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	case usable:
		return keys, nil
	default:
		return nil, fmt.Errorf("OIDC signing keys are unavailable: %w", fetchErr)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys == nil || v.now().Sub(v.fetched) >= oidcStaleKeyLimit {
		return nil, fmt.Errorf("OIDC signing keys are unavailable: %w", v.fetchErr)
	}
	return v.keys, nil
}

// refresh fetches the issuer's keys for the caller that started the fetch
// and wakes the callers waiting for it.
func (v *OIDCVerifier) refresh(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), oidcFetchTimeout)
	defer cancel()
	keys, err := v.fetchKeys(ctx)
	v.mu.Lock()
	defer v.mu.Unlock()
	if err == nil {
		v.keys, v.fetched = keys, v.now()
	}
	v.fetchErr = err
	close(v.fetching)
	v.fetching = nil
}

// fetchKeys performs OpenID discovery and downloads the issuer's JWKS. An
// issuer that advertises no ID token algorithms gets RS256, the OIDC default.
func (v *OIDCVerifier) fetchKeys(ctx context.Context) (*issuerKeys, error) {
	var discovery struct {
		Issuer     string   `json:"issuer"`
		JWKSURI    string   `json:"jwks_uri"`
		Algorithms []string `json:"id_token_signing_alg_values_supported"`
	}
	document, err := v.get(ctx, strings.TrimSuffix(v.settings.IssuerURL, "/")+"/.well-known/openid-configuration")
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	if err := json.Unmarshal(document, &discovery); err != nil || discovery.Issuer != v.settings.IssuerURL {
		return nil, errors.New("OIDC discovery document does not match the configured issuer")
	}
	keysURL, err := url.Parse(discovery.JWKSURI)
	if err != nil || keysURL.Scheme != "https" || keysURL.Host == "" {
		return nil, errors.New("OIDC jwks_uri must be an HTTPS URL")
	}
	advertised := discovery.Algorithms
	if len(advertised) == 0 {
		advertised = []string{jwa.RS256().String()}
	}
	var algorithms []jwa.SignatureAlgorithm
	for _, algorithm := range oidcAlgorithms {
		if slices.Contains(advertised, algorithm.String()) {
			algorithms = append(algorithms, algorithm)
		}
	}
	if len(algorithms) == 0 {
		return nil, errors.New("OIDC issuer advertises no supported asymmetric ID token algorithm")
	}
	encoded, err := v.get(ctx, keysURL.String())
	if err != nil {
		return nil, fmt.Errorf("OIDC JWKS: %w", err)
	}
	set, err := jwk.Parse(encoded)
	if err != nil {
		return nil, err
	}
	return &issuerKeys{set: set, algorithms: algorithms}, nil
}

// get reads one bounded HTTPS document.
func (v *OIDCVerifier) get(ctx context.Context, target string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	response, err := v.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, oidcDocumentLimit+1))
	if err != nil {
		return nil, err
	}
	if len(body) > oidcDocumentLimit {
		return nil, errors.New("document too large")
	}
	return body, nil
}

// emailVerified reports whether an email username may be trusted. Like the
// Kubernetes OIDC authenticator, it rejects a token whose email_verified claim
// is present but not true; many issuers omit the claim for verified emails.
func emailVerified(token jwt.Token, usernameClaim string) bool {
	if usernameClaim != "email" {
		return true
	}
	verified, present := token.Field("email_verified")
	return !present || verified == true
}

// stringClaim reads a string claim by name.
func stringClaim(token jwt.Token, name string) (string, bool) {
	value, ok := token.Field(name)
	if !ok {
		return "", false
	}
	text, ok := value.(string)
	return text, ok
}

// stringsClaim reads an optional array-of-strings claim by name. Some issuers
// send a single group as a string, or null for none.
func stringsClaim(token jwt.Token, name string) ([]string, error) {
	value, ok := token.Field(name)
	if !ok {
		return nil, nil
	}
	switch typed := value.(type) {
	case nil:
		return nil, nil
	case string:
		return []string{typed}, nil
	case []string:
		return append([]string(nil), typed...), nil
	case []any:
		result := make([]string, 0, len(typed))
		for _, item := range typed {
			text, ok := item.(string)
			if !ok {
				return nil, errors.New("groups claim must contain only strings")
			}
			result = append(result, text)
		}
		return result, nil
	default:
		return nil, errors.New("groups claim must be an array of strings")
	}
}
