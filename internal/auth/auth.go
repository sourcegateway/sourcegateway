// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwt"
	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

var (
	ErrInvalid     = errors.New("invalid credentials")
	ErrUnavailable = errors.New("authentication unavailable")
)

const maximumCachedTokens = 4096

// Identity names an authenticated Kubernetes ServiceAccount or OIDC user.
// ServiceAccount fields are empty for users and user fields are empty for
// ServiceAccounts.
type Identity struct {
	Namespace string
	Name      string
	UID       string
	Issuer    string
	Username  string
	Subject   string
	Groups    []string
}

// IsUser reports whether the identity is an OIDC user.
func (i Identity) IsUser() bool { return i.Subject != "" }

// Principal returns a stable label for logs and upload ownership. Users are
// qualified by issuer, because two issuers may assert the same subject.
func (i Identity) Principal() string {
	if i.IsUser() {
		return "user:" + i.Issuer + "#" + i.Subject
	}
	return "serviceaccount:" + i.UID
}

// Reviewer submits Kubernetes TokenReview requests.
type Reviewer interface {
	Review(context.Context, *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error)
}

// kubeReviewer adapts a Kubernetes client to Reviewer.
type kubeReviewer struct{ client kubernetes.Interface }

// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create

// NewKubernetesReviewer returns a reviewer backed by the Kubernetes API.
func NewKubernetesReviewer(client kubernetes.Interface) Reviewer {
	return &kubeReviewer{client: client}
}

// Review submits a TokenReview to Kubernetes.
func (r *kubeReviewer) Review(ctx context.Context, review *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
	return r.client.AuthenticationV1().TokenReviews().Create(ctx, review, metav1.CreateOptions{})
}

// cacheEntry retains a verified identity until its safe expiry.
type cacheEntry struct {
	identity Identity
	expires  time.Time
}

// Authenticator validates and briefly caches ServiceAccount tokens and,
// when configured, validates OIDC ID tokens.
type Authenticator struct {
	reviewer Reviewer
	oidc     map[string]*OIDCVerifier
	audience string
	now      func() time.Time
	mu       sync.Mutex
	cache    map[[32]byte]cacheEntry
}

// New constructs an Authenticator for the required ServiceAccount token
// audience that also accepts ID tokens from each verifier's issuer. Issuer
// URLs are unique; configuration validation rejects duplicates.
func New(reviewer Reviewer, audience string, issuers ...*OIDCVerifier) *Authenticator {
	oidc := make(map[string]*OIDCVerifier, len(issuers))
	for _, verifier := range issuers {
		oidc[verifier.settings.IssuerURL] = verifier
	}
	return &Authenticator{reviewer: reviewer, oidc: oidc, audience: audience, now: time.Now, cache: make(map[[32]byte]cacheEntry)}
}

// Authenticate validates an ID token from a configured OIDC issuer, chosen by
// its iss claim, or a ServiceAccount token, and returns its identity.
func (a *Authenticator) Authenticate(ctx context.Context, token string) (Identity, error) {
	if verifier := a.oidc[tokenIssuer(token)]; verifier != nil {
		return verifier.Verify(ctx, token)
	}
	return a.authenticateServiceAccount(ctx, token)
}

// authenticateServiceAccount validates a token with TokenReview, caching results briefly.
func (a *Authenticator) authenticateServiceAccount(ctx context.Context, token string) (Identity, error) {
	if token == "" {
		return Identity{}, ErrInvalid
	}
	hash := sha256.Sum256([]byte(token))
	now := a.now()
	a.mu.Lock()
	if cached, ok := a.cache[hash]; ok && now.Before(cached.expires) {
		a.mu.Unlock()
		return cached.identity, nil
	}
	delete(a.cache, hash)
	a.mu.Unlock()

	// Ask Kubernetes only after a cache miss.
	review, err := a.reviewer.Review(ctx, &authenticationv1.TokenReview{Spec: authenticationv1.TokenReviewSpec{
		Token: token, Audiences: []string{a.audience},
	}})
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	identity, err := a.validate(review)
	if err != nil {
		return Identity{}, err
	}
	expires := now.Add(30 * time.Second)
	if tokenExpiry, ok := jwtExpiry(token); ok && tokenExpiry.Before(expires) {
		expires = tokenExpiry
	}
	if expires.After(now) {
		// Prune stale entries and bound the cache before inserting.
		a.mu.Lock()
		var oldestHash [32]byte
		oldestExpiry := time.Time{}
		for cachedHash, cached := range a.cache {
			if !now.Before(cached.expires) {
				delete(a.cache, cachedHash)
				continue
			}
			if oldestExpiry.IsZero() || cached.expires.Before(oldestExpiry) {
				oldestHash, oldestExpiry = cachedHash, cached.expires
			}
		}
		if len(a.cache) >= maximumCachedTokens {
			delete(a.cache, oldestHash)
		}
		a.cache[hash] = cacheEntry{identity: identity, expires: expires}
		a.mu.Unlock()
	}
	return identity, nil
}

// validate extracts a complete ServiceAccount identity from a TokenReview.
func (a *Authenticator) validate(review *authenticationv1.TokenReview) (Identity, error) {
	if review == nil || !review.Status.Authenticated || review.Status.User.UID == "" {
		return Identity{}, ErrInvalid
	}
	audienceOK := false
	for _, audience := range review.Status.Audiences {
		if audience == a.audience {
			audienceOK = true
		}
	}
	if !audienceOK {
		return Identity{}, ErrInvalid
	}
	const prefix = "system:serviceaccount:"
	parts := strings.Split(strings.TrimPrefix(review.Status.User.Username, prefix), ":")
	if !strings.HasPrefix(review.Status.User.Username, prefix) || len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Identity{}, ErrInvalid
	}
	requiredGroups := map[string]bool{
		"system:serviceaccounts":             false,
		"system:serviceaccounts:" + parts[0]: false,
	}
	for _, group := range review.Status.User.Groups {
		if _, required := requiredGroups[group]; required {
			requiredGroups[group] = true
		}
	}
	for _, present := range requiredGroups {
		if !present {
			return Identity{}, ErrInvalid
		}
	}
	return Identity{Namespace: parts[0], Name: parts[1], UID: review.Status.User.UID}, nil
}

// jwtExpiry reads an unverified JWT expiry solely to cap cache lifetime.
func jwtExpiry(token string) (time.Time, bool) {
	// TokenReview is authoritative. The unverified expiry can only shorten the
	// 30-second positive cache; it is never used to authenticate the token.
	parsed, err := jwt.ParseInsecure([]byte(token))
	if err != nil {
		return time.Time{}, false
	}
	return parsed.Expiration()
}

// contextKey keeps authenticated identities private to this package.
type contextKey struct{}

// IdentityFromContext returns the identity attached by Middleware.
func IdentityFromContext(ctx context.Context) (Identity, bool) {
	identity, ok := ctx.Value(contextKey{}).(Identity)
	return identity, ok
}

// IsRegistryPath reports whether path belongs to the OCI Distribution API.
func IsRegistryPath(path string) bool {
	return path == "/v2" || strings.HasPrefix(path, "/v2/")
}

// Middleware authenticates a token before invoking the next handler. The
// token arrives as a Bearer credential or as the password of Basic
// credentials, so Git credential helpers and docker login work too.
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		token, ok := bearerToken(request.Header.Get("Authorization"))
		if !ok {
			token, ok = basicPassword(request)
		}
		if !ok {
			writeAuthError(response, request, http.StatusUnauthorized)
			return
		}
		identity, err := a.Authenticate(request.Context(), token)
		if err != nil {
			if errors.Is(err, ErrUnavailable) {
				writeAuthError(response, request, http.StatusServiceUnavailable)
			} else {
				writeAuthError(response, request, http.StatusUnauthorized)
			}
			return
		}
		next.ServeHTTP(response, request.WithContext(context.WithValue(request.Context(), contextKey{}, identity)))
	})
}

// bearerToken extracts a single-token Bearer credential.
func bearerToken(header string) (string, bool) {
	token := strings.TrimPrefix(header, "Bearer ")
	if !strings.HasPrefix(header, "Bearer ") || token == "" || strings.Contains(token, " ") {
		return "", false
	}
	return token, true
}

// basicPassword extracts the token a client sends as its Basic password; the username is ignored.
func basicPassword(request *http.Request) (string, bool) {
	_, password, ok := request.BasicAuth()
	if !ok || password == "" || strings.ContainsAny(password, " \t\r\n") {
		return "", false
	}
	return password, true
}

// writeAuthError emits a non-cacheable authentication failure. A 401
// challenges for Basic credentials, which makes Git ask its credential helper;
// registry requests get the OCI error envelope.
func writeAuthError(response http.ResponseWriter, request *http.Request, status int) {
	response.Header().Set("Cache-Control", "no-store")
	if status == http.StatusUnauthorized {
		response.Header().Set("WWW-Authenticate", `Basic realm="Source Gateway"`)
	}
	if !IsRegistryPath(request.URL.Path) {
		response.Header().Set("Content-Type", "text/plain; charset=utf-8")
		response.WriteHeader(status)
		_, _ = response.Write([]byte(http.StatusText(status) + "\n"))
		return
	}
	code := "UNAUTHORIZED"
	if status != http.StatusUnauthorized {
		code = "UNAVAILABLE"
	}
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	response.WriteHeader(status)
	_, _ = fmt.Fprintf(response, `{"errors":[{"code":%q,"message":%q}]}`+"\n", code, strings.ToLower(http.StatusText(status)))
}
