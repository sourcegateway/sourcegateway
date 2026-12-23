// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// fakeUpstream is a registry that requires bearer tokens from a separate token service.
type fakeUpstream struct {
	registry, tokens *httptest.Server
	mu               sync.Mutex
	tokenAuth        []string
	scopes           []string
	manifest         []byte
	advertised       string
}

// newFakeUpstream starts a registry and token service on different origins.
func newFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	upstream := &fakeUpstream{manifest: []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"digest":"sha256:` + strings.Repeat("a", 64) + `","size":2},"layers":[]}`)}
	upstream.advertised = DigestOf(upstream.manifest)
	upstream.tokens = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		upstream.mu.Lock()
		upstream.tokenAuth = append(upstream.tokenAuth, request.Header.Get("Authorization"))
		upstream.scopes = append(upstream.scopes, request.URL.Query().Get("scope"))
		upstream.mu.Unlock()
		_, _ = response.Write([]byte(`{"token":"scoped-token","expires_in":300}`))
	}))
	upstream.registry = httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer scoped-token" {
			response.Header().Set("WWW-Authenticate", `Bearer realm="`+upstream.tokens.URL+`/token",service="fake"`)
			response.WriteHeader(http.StatusUnauthorized)
			return
		}
		response.Header().Set("Content-Type", MediaTypeOCIManifest)
		response.Header().Set("Docker-Content-Digest", upstream.advertised)
		_, _ = response.Write(upstream.manifest)
	}))
	t.Cleanup(upstream.registry.Close)
	t.Cleanup(upstream.tokens.Close)
	return upstream
}

// origin returns a test server's origin.
func serverOrigin(server *httptest.Server) string {
	parsed, _ := url.Parse(server.URL)
	return origin(parsed)
}

// TestUpstreamSendsCredentialsOnlyToTrustedTokenServices fails if Basic
// credentials leak to a token realm the operator did not configure.
func TestUpstreamSendsCredentialsOnlyToTrustedTokenServices(t *testing.T) {
	for _, test := range []struct {
		name        string
		tokenOrigin func(*fakeUpstream) string
		wantBasic   bool
	}{
		{name: "untrusted realm", tokenOrigin: func(*fakeUpstream) string { return "" }},
		{name: "configured realm", tokenOrigin: func(upstream *fakeUpstream) string { return serverOrigin(upstream.tokens) }, wantBasic: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			upstream := newFakeUpstream(t)
			backend := NewUpstream(UpstreamConfig{
				Origin: serverOrigin(upstream.registry), Username: "robot", Password: "secret", TokenOrigin: test.tokenOrigin(upstream),
				InsecureOrigins: []string{serverOrigin(upstream.registry), serverOrigin(upstream.tokens)},
			})
			descriptor, body, err := backend.ResolveTag(t.Context(), "apps/hello", "v1")
			if err != nil || descriptor.Digest != upstream.advertised || descriptor.MediaType != MediaTypeOCIManifest || string(body) != string(upstream.manifest) {
				t.Fatalf("ResolveTag() = %+v, %v", descriptor, err)
			}
			if len(upstream.tokenAuth) != 1 || strings.HasPrefix(upstream.tokenAuth[0], "Basic ") != test.wantBasic {
				t.Fatalf("token service saw Authorization %q; want Basic = %t", upstream.tokenAuth, test.wantBasic)
			}
			if upstream.scopes[0] != "repository:apps/hello:pull" {
				t.Fatalf("token scope = %q", upstream.scopes[0])
			}
		})
	}
}

// TestUpstreamRejectsContentThatDoesNotMatchItsDigest keeps a lying upstream out of the cache.
func TestUpstreamRejectsContentThatDoesNotMatchItsDigest(t *testing.T) {
	upstream := newFakeUpstream(t)
	upstream.advertised = "sha256:" + strings.Repeat("b", 64)
	backend := NewUpstream(UpstreamConfig{Origin: serverOrigin(upstream.registry), InsecureOrigins: []string{serverOrigin(upstream.registry), serverOrigin(upstream.tokens)}})
	if _, _, err := backend.ResolveTag(t.Context(), "apps/hello", "v1"); !errors.Is(err, ErrDigestInvalid) {
		t.Fatalf("ResolveTag() = %v; want ErrDigestInvalid", err)
	}
	if _, _, err := backend.Manifest(t.Context(), "apps/hello", upstream.advertised); !errors.Is(err, ErrDigestInvalid) {
		t.Fatalf("Manifest() = %v; want ErrDigestInvalid", err)
	}
}
