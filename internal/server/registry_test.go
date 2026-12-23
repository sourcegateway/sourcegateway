// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podplane/adapters/storage"
	"github.com/podplane/adapters/storage/memory"
	"github.com/sourcegateway/sourcegateway/api/v1alpha1"
	"github.com/sourcegateway/sourcegateway/internal/auth"
	"github.com/sourcegateway/sourcegateway/internal/objectcache"
	"github.com/sourcegateway/sourcegateway/internal/oci"
	"github.com/sourcegateway/sourcegateway/internal/policy"
	"github.com/sourcegateway/sourcegateway/internal/routing"
	authenticationv1 "k8s.io/api/authentication/v1"
)

// tokenReviewer maps each test token to the ServiceAccount of the same name.
type tokenReviewer struct{}

// Review authenticates any token as system:serviceaccount:agents:<token>.
func (tokenReviewer) Review(_ context.Context, review *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
	name := review.Spec.Token
	return &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{
		Authenticated: true, Audiences: []string{"sourcegateway.dev"},
		User: authenticationv1.UserInfo{Username: "system:serviceaccount:agents:" + name, UID: "uid-" + name, Groups: []string{"system:serviceaccounts", "system:serviceaccounts:agents"}},
	}}, nil
}

// newRegistryTestServer serves one bucket-backed registry at /v2/agents/images/.
// wrap, when set, decorates the backend, and rules extend the base policy.
func newRegistryTestServer(t *testing.T, wrap func(oci.Backend) oci.Backend, rules ...v1alpha1.RegistryAuthorizationRule) (http.Handler, storage.Bucket) {
	t.Helper()
	objects := &memory.Bucket{}
	var backend oci.Backend = oci.NewBucket(objects, nil)
	if err := backend.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	if wrap != nil {
		backend = wrap(backend)
	}
	compiled, err := policy.CompileRegistry(append([]v1alpha1.RegistryAuthorizationRule{
		{Name: "pull", Operations: []string{"registry.pull"}, Allow: `!(sa.name in ["outsider", "limited"])`},
		{Name: "push", Operations: []string{"registry.create"}, Allow: `sa.name in ["writer", "intruder"]`},
		{Name: "delete", Operations: []string{"registry.delete"}, Allow: `sa.name == "writer"`},
	}, rules...))
	if err != nil {
		t.Fatal(err)
	}
	registry := routing.NewRegistry()
	registry.Publish(&routing.Snapshot{Registries: map[string]*routing.RegistrySource{"agents/images": {
		Namespace: "agents", Name: "images", CacheBucket: "registry/agents/images/test", Policy: compiled, Provider: backend,
		Capacity: 1 << 20, TTL: time.Minute, Requests: registry.RequestGate("registry/agents/images"), ProviderRequests: routing.NewRequestGate(),
	}}})
	cache, err := objectcache.Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	handler := newRegistryHandler(registry, slog.New(slog.DiscardHandler), t.TempDir(), cache, 1<<20)
	return auth.New(tokenReviewer{}, "sourcegateway.dev").Middleware(handler), objects
}

// send performs one authenticated request.
func send(handler http.Handler, token, method, target, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

// TestRegistryUploadsVerifyDigestsAndOwnership covers the chunked upload
// protocol: sessions belong to their creator, content must match its digest,
// and committed blobs land at the backend repository without the route prefix.
func TestRegistryUploadsVerifyDigestsAndOwnership(t *testing.T) {
	handler, objects := newRegistryTestServer(t, nil)
	start := send(handler, "writer", http.MethodPost, "/v2/agents/images/apps/hello/blobs/uploads/", "")
	location := start.Header().Get("Location")
	if start.Code != http.StatusAccepted || !strings.HasPrefix(location, "/v2/agents/images/apps/hello/blobs/uploads/") {
		t.Fatalf("start upload = %d %q", start.Code, location)
	}
	if response := send(handler, "intruder", http.MethodPatch, location, "stolen"); response.Code != http.StatusNotFound {
		t.Fatalf("another principal's PATCH = %d; want 404", response.Code)
	}
	if response := send(handler, "writer", http.MethodPatch, location, "hello "); response.Code != http.StatusAccepted || response.Header().Get("Range") != "0-5" {
		t.Fatalf("PATCH = %d range %q", response.Code, response.Header().Get("Range"))
	}
	digest := oci.DigestOf([]byte("hello world"))
	wrong := send(handler, "writer", http.MethodPut, location+"?digest="+oci.DigestOf([]byte("other")), "world")
	if wrong.Code != http.StatusBadRequest || !strings.Contains(wrong.Body.String(), "DIGEST_INVALID") {
		t.Fatalf("mismatched PUT = %d %s", wrong.Code, wrong.Body.String())
	}
	if _, err := objects.Head(t.Context(), oci.BlobKey("apps/hello", oci.DigestOf([]byte("hello world")))); err == nil {
		t.Fatal("mismatched upload reached the backend")
	}
	// A failed digest check ends the session; a fresh monolithic upload succeeds.
	monolithic := send(handler, "writer", http.MethodPost, "/v2/agents/images/apps/hello/blobs/uploads/?digest="+digest, "hello world")
	if monolithic.Code != http.StatusCreated || monolithic.Header().Get("Docker-Content-Digest") != digest {
		t.Fatalf("monolithic upload = %d %s", monolithic.Code, monolithic.Body.String())
	}
	stored, _, err := storage.ReadAll(t.Context(), objects, oci.BlobKey("apps/hello", digest))
	if err != nil || string(stored) != "hello world" {
		t.Fatalf("backend blob = %q, %v", stored, err)
	}
	blob := send(handler, "reader", http.MethodGet, "/v2/agents/images/apps/hello/blobs/"+digest, "")
	if blob.Code != http.StatusOK || blob.Body.String() != "hello world" {
		t.Fatalf("GET blob = %d %q", blob.Code, blob.Body.String())
	}
	for token, want := range map[string]int{"reader": http.StatusForbidden, "outsider": http.StatusForbidden} {
		if response := send(handler, token, http.MethodPost, "/v2/agents/images/apps/hello/blobs/uploads/", ""); response.Code != want {
			t.Errorf("%s upload = %d; want %d", token, response.Code, want)
		}
	}
	denied := send(handler, "outsider", http.MethodGet, "/v2/agents/images/apps/hello/blobs/"+digest, "")
	body, _ := io.ReadAll(denied.Body)
	if denied.Code != http.StatusForbidden || !strings.Contains(string(body), "DENIED") {
		t.Fatalf("denied pull = %d %s", denied.Code, body)
	}
	if response := send(handler, "reader", http.MethodGet, "/v2/agents/missing/apps/hello/blobs/"+digest, ""); response.Code != http.StatusNotFound {
		t.Fatalf("unknown registry = %d; want 404", response.Code)
	}
}

// TestRegistryUploadSessionsAreLimitedPerPrincipal fails if one principal can
// open every upload session and block pushes for everyone else.
func TestRegistryUploadSessionsAreLimitedPerPrincipal(t *testing.T) {
	handler, _ := newRegistryTestServer(t, nil)
	for range maximumUploadsPerPrincipal {
		if response := send(handler, "writer", http.MethodPost, "/v2/agents/images/apps/hello/blobs/uploads/", ""); response.Code != http.StatusAccepted {
			t.Fatalf("upload start = %d; want 202", response.Code)
		}
	}
	if response := send(handler, "writer", http.MethodPost, "/v2/agents/images/apps/hello/blobs/uploads/", ""); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("upload past the per-principal limit = %d; want 503", response.Code)
	}
	if response := send(handler, "intruder", http.MethodPost, "/v2/agents/images/apps/hello/blobs/uploads/", ""); response.Code != http.StatusAccepted {
		t.Fatalf("another principal's upload = %d; want 202", response.Code)
	}
}

// TestTagCacheKeepsPushedTagOverStaleRead fails if a lookup that read a tag
// before a push can overwrite the pushed value when it fills the cache.
func TestTagCacheKeepsPushedTagOverStaleRead(t *testing.T) {
	cache := newTTLCache[string]()
	_, generation, _ := cache.get("latest")
	cache.put("latest", "pushed", time.Minute)
	cache.fill(generation, "latest", "stale", time.Minute)
	if value, _, ok := cache.get("latest"); !ok || value != "pushed" {
		t.Fatalf("cached tag = %q, %v; want the pushed value", value, ok)
	}
}

// slowUpstream is a Distribution registry whose tag lookups are slow enough
// that two unserialized pushes would both see the tag as missing.
type slowUpstream struct {
	mu   sync.Mutex
	tags map[string]string
	puts int
}

// ServeHTTP answers manifest HEAD and PUT for any repository.
func (u *slowUpstream) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	reference := request.URL.Path[strings.LastIndex(request.URL.Path, "/")+1:]
	switch request.Method {
	case http.MethodHead:
		time.Sleep(100 * time.Millisecond)
		u.mu.Lock()
		digest, found := u.tags[reference]
		u.mu.Unlock()
		if !found {
			response.WriteHeader(http.StatusNotFound)
			return
		}
		response.Header().Set("Docker-Content-Digest", digest)
	case http.MethodPut:
		body, _ := io.ReadAll(request.Body)
		u.mu.Lock()
		u.tags[reference] = oci.DigestOf(body)
		u.puts++
		u.mu.Unlock()
		response.Header().Set("Docker-Content-Digest", oci.DigestOf(body))
		response.WriteHeader(http.StatusCreated)
	default:
		response.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// TestRegistryUpstreamCreateOnlyPushesCannotOverwriteEachOther fails if the
// gateway lets two concurrent create-only pushes of one upstream tag both pass
// the "tag is new" check, through one registry or two that name the same upstream.
func TestRegistryUpstreamCreateOnlyPushesCannotOverwriteEachOther(t *testing.T) {
	compiled, err := policy.CompileRegistry([]v1alpha1.RegistryAuthorizationRule{
		{Name: "create-only", Operations: []string{"registry.pull", "registry.create"}, Allow: `sa.name == "writer"`},
	})
	if err != nil {
		t.Fatal(err)
	}
	manifest := func(config string) string {
		return `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` +
			strings.Repeat(config, 64) + `","size":2},"layers":[]}`
	}
	for _, test := range []struct{ name, first, second string }{
		{name: "same registry", first: "zot", second: "zot"},
		{name: "aliased registries", first: "zot", second: "zot-alias"},
	} {
		t.Run(test.name, func(t *testing.T) {
			upstream := &slowUpstream{tags: make(map[string]string)}
			server := httptest.NewServer(upstream)
			t.Cleanup(server.Close)
			registry := routing.NewRegistry()
			sources := map[string]*routing.RegistrySource{}
			for _, name := range []string{"zot", "zot-alias"} {
				// Aliases get separate upstream clients, as the controller builds one per ContainerRegistry.
				backend := oci.NewUpstream(oci.UpstreamConfig{Origin: server.URL, InsecureOrigins: []string{server.URL}})
				sources["agents/"+name] = &routing.RegistrySource{
					Namespace: "agents", Name: name, CacheBucket: "registry/agents/" + name, Policy: compiled, Provider: backend,
					Backend:  v1alpha1.RegistryBackend{Provider: "registry", Endpoint: server.URL},
					Capacity: 1 << 20, TTL: time.Minute, Requests: registry.RequestGate("registry/agents/" + name), ProviderRequests: routing.NewRequestGate(),
				}
			}
			registry.Publish(&routing.Snapshot{Registries: sources})
			cache, err := objectcache.Open(t.TempDir(), 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			handler := auth.New(tokenReviewer{}, "sourcegateway.dev").Middleware(newRegistryHandler(registry, slog.New(slog.DiscardHandler), t.TempDir(), cache, 1<<20))
			bodies := []string{manifest("a"), manifest("b")}
			codes := make([]int, 2)
			var wait sync.WaitGroup
			for index, name := range []string{test.first, test.second} {
				wait.Go(func() {
					response := send(handler, "writer", http.MethodPut, "/v2/agents/"+name+"/apps/hello/manifests/v1", bodies[index])
					codes[index] = response.Code
				})
			}
			wait.Wait()
			winners := 0
			for index, code := range codes {
				switch code {
				case http.StatusCreated:
					winners++
					if got := upstream.tags["v1"]; got != oci.DigestOf([]byte(bodies[index])) {
						t.Errorf("upstream tag = %s; want the accepted push %s", got, oci.DigestOf([]byte(bodies[index])))
					}
				case http.StatusForbidden:
				default:
					t.Errorf("push %d = %d; want 201 or 403", index, code)
				}
			}
			if winners != 1 || upstream.puts != 1 {
				t.Fatalf("codes = %v, upstream PUTs = %d; want exactly one create to reach the upstream", codes, upstream.puts)
			}
		})
	}
}

// TestRegistryPushPolicySeesManifestFields fails if request.subject,
// request.artifactType, or request.previousDigest are missing or wrong on a
// manifest push: an attester may push only SBOM referrers, and a tag may move
// only from the digest a rule names, on bucket and upstream backends.
func TestRegistryPushPolicySeesManifestFields(t *testing.T) {
	config := "application/vnd.oci.image.config.v1+json"
	first := testManifest(config, "", "", "first")
	second := testManifest(config, "", "", "second")
	third := testManifest(config, "", "", "third")
	subject := oci.DigestOf([]byte(first))
	rules := []v1alpha1.RegistryAuthorizationRule{
		// The attach-attestations rule from docs/container-registries.md.
		{Name: "attest", Operations: []string{"registry.create"}, Allow: `sa.name == "attester" && (request.subject != ""
			? request.artifactType in ["application/spdx+json", "application/vnd.dev.cosign.artifact.sig.v1+json"]
			: request.tag == "" && request.artifactType == "")`},
		{Name: "advance", Operations: []string{"registry.update"}, Allow: `sa.name == "writer" && request.previousDigest == "` + subject + `"`},
	}
	upstreamHandler := func(t *testing.T) http.Handler {
		upstream := httptest.NewServer(&slowUpstream{tags: make(map[string]string)})
		t.Cleanup(upstream.Close)
		compiled, err := policy.CompileRegistry(append([]v1alpha1.RegistryAuthorizationRule{
			{Name: "push", Operations: []string{"registry.create"}, Allow: `sa.name == "writer"`},
		}, rules...))
		if err != nil {
			t.Fatal(err)
		}
		registry := routing.NewRegistry()
		registry.Publish(&routing.Snapshot{Registries: map[string]*routing.RegistrySource{"agents/images": {
			Namespace: "agents", Name: "images", CacheBucket: "registry/agents/images", Policy: compiled,
			Provider: oci.NewUpstream(oci.UpstreamConfig{Origin: upstream.URL, InsecureOrigins: []string{upstream.URL}}),
			Backend:  v1alpha1.RegistryBackend{Provider: "registry", Endpoint: upstream.URL},
			Capacity: 1 << 20, TTL: time.Minute, Requests: registry.RequestGate("registry/agents/images"), ProviderRequests: routing.NewRequestGate(),
		}}})
		cache, err := objectcache.Open(t.TempDir(), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return auth.New(tokenReviewer{}, "sourcegateway.dev").Middleware(newRegistryHandler(registry, slog.New(slog.DiscardHandler), t.TempDir(), cache, 1<<20))
	}
	bucketHandler := func(t *testing.T) http.Handler {
		handler, _ := newRegistryTestServer(t, nil, rules...)
		if response := send(handler, "writer", http.MethodPost, "/v2/agents/images/apps/hello/blobs/uploads/?digest="+oci.DigestOf([]byte("{}")), "{}"); response.Code != http.StatusCreated {
			t.Fatalf("config upload = %d", response.Code)
		}
		return handler
	}
	for name, newHandler := range map[string]func(*testing.T) http.Handler{"bucket": bucketHandler, "upstream": upstreamHandler} {
		t.Run(name, func(t *testing.T) {
			handler := newHandler(t)
			push := func(token, reference, manifest string, want int) {
				t.Helper()
				if response := send(handler, token, http.MethodPut, "/v2/agents/images/apps/hello/manifests/"+reference, manifest); response.Code != want {
					t.Fatalf("%s PUT %s = %d %s; want %d", token, reference, response.Code, response.Body.String(), want)
				}
			}
			digestOf := func(manifest string) string { return oci.DigestOf([]byte(manifest)) }
			push("writer", "v1", first, http.StatusCreated)
			if name == "bucket" {
				sbom := testManifest("application/vnd.oci.empty.v1+json", "application/spdx+json", subject, "sbom")
				// Without artifactType, the config media type is the artifact type.
				fallback := testManifest("application/spdx+json", "", subject, "fallback")
				signature := testManifest("application/vnd.example.signature", "", subject, "signature")
				orphan := testManifest("application/vnd.oci.empty.v1+json", "application/spdx+json", "", "orphan")
				if response := send(handler, "attester", http.MethodPost, "/v2/agents/images/apps/hello/blobs/uploads/?digest="+oci.DigestOf([]byte("layer")), "layer"); response.Code != http.StatusCreated {
					t.Fatalf("attester blob upload = %d; want 201", response.Code)
				}
				push("attester", digestOf(sbom), sbom, http.StatusCreated)
				push("attester", digestOf(fallback), fallback, http.StatusCreated)
				push("attester", digestOf(signature), signature, http.StatusForbidden)
				push("attester", digestOf(orphan), orphan, http.StatusForbidden)
				push("attester", digestOf(second), second, http.StatusForbidden)
				push("attester", "v2", second, http.StatusForbidden)
			}
			push("writer", "v1", second, http.StatusCreated)
			push("writer", "v1", third, http.StatusForbidden)
			response := send(handler, "writer", http.MethodHead, "/v2/agents/images/apps/hello/manifests/v1", "")
			if name == "bucket" && response.Header().Get("Docker-Content-Digest") != digestOf(second) {
				t.Fatalf("v1 = %q; want the second manifest", response.Header().Get("Docker-Content-Digest"))
			}
		})
	}
}

// referrersIndex is a decoded referrers API response.
type referrersIndex struct {
	MediaType string           `json:"mediaType"`
	Manifests []oci.Descriptor `json:"manifests"`
}

// listReferrers fetches a subject's referrers and returns the listed digests.
func listReferrers(t *testing.T, handler http.Handler, token, target string) (*httptest.ResponseRecorder, []oci.Descriptor) {
	t.Helper()
	response := send(handler, token, http.MethodGet, target, "")
	if response.Code != http.StatusOK {
		return response, nil
	}
	var index referrersIndex
	if response.Header().Get("Content-Type") != oci.MediaTypeOCIIndex || json.Unmarshal(response.Body.Bytes(), &index) != nil || index.MediaType != oci.MediaTypeOCIIndex || index.Manifests == nil {
		t.Fatalf("referrers response = %q %s", response.Header().Get("Content-Type"), response.Body.String())
	}
	return response, index.Manifests
}

// digests returns the digests of descriptors.
func digests(descriptors []oci.Descriptor) []string {
	out := make([]string, 0, len(descriptors))
	for _, descriptor := range descriptors {
		out = append(out, descriptor.Digest)
	}
	return out
}

// testManifest is an OCI image manifest with an empty config blob, an
// optional artifact type, and an optional subject.
func testManifest(configType, artifactType, subject, title string) string {
	empty := oci.DigestOf([]byte("{}"))
	body := `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"`
	if artifactType != "" {
		body += `,"artifactType":"` + artifactType + `"`
	}
	body += `,"config":{"mediaType":"` + configType + `","digest":"` + empty + `","size":2},"layers":[]`
	if subject != "" {
		body += `,"subject":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"` + subject + `","size":10}`
	}
	return body + `,"annotations":{"org.opencontainers.image.title":"` + title + `"}}`
}

// gatedBackend holds Referrers results until its gate opens, after it has read the backend.
type gatedBackend struct {
	oci.Backend
	read, gate chan struct{}
}

// Referrers reads the backend, reports the read, then waits for the gate.
func (b *gatedBackend) Referrers(ctx context.Context, repository, digest string) ([]oci.Descriptor, error) {
	referrers, err := b.Backend.Referrers(ctx, repository, digest)
	if b.gate != nil {
		b.read <- struct{}{}
		<-b.gate
	}
	return referrers, err
}

// TestRegistryBucketReferrers covers the referrers API on a bucket backend:
// OCI-Subject on push, artifactType filtering, per-referrer authorization,
// and lists that never stay stale after pushes or deletes through the gateway.
func TestRegistryBucketReferrers(t *testing.T) {
	image := testManifest("application/vnd.oci.image.config.v1+json", "", "", "image")
	subject := oci.DigestOf([]byte(image))
	sbom := testManifest("application/vnd.oci.empty.v1+json", "application/spdx+json", subject, "sbom")
	signature := testManifest("application/vnd.example.signature", "", subject, "signature")
	hidden := testManifest("application/vnd.oci.empty.v1+json", "application/spdx+json", subject, "hidden")
	gated := &gatedBackend{read: make(chan struct{})}
	handler, objects := newRegistryTestServer(t, func(backend oci.Backend) oci.Backend { gated.Backend = backend; return gated },
		v1alpha1.RegistryAuthorizationRule{Name: "limited", Operations: []string{"registry.pull"}, Allow: `sa.name == "limited" && request.digest != "` + oci.DigestOf([]byte(hidden)) + `"`})
	base := "/v2/agents/images/apps/hello/"
	if response := send(handler, "writer", http.MethodPost, base+"blobs/uploads/?digest="+oci.DigestOf([]byte("{}")), "{}"); response.Code != http.StatusCreated {
		t.Fatalf("config upload = %d", response.Code)
	}
	put := func(reference, manifest string) *httptest.ResponseRecorder {
		t.Helper()
		response := send(handler, "writer", http.MethodPut, base+"manifests/"+reference, manifest)
		if response.Code != http.StatusCreated {
			t.Fatalf("PUT %s = %d %s", reference, response.Code, response.Body.String())
		}
		return response
	}
	// A referrer may arrive before its subject, as the distribution spec allows.
	if got := put(oci.DigestOf([]byte(sbom)), sbom).Header().Get("OCI-Subject"); got != subject {
		t.Fatalf("OCI-Subject = %q; want %s", got, subject)
	}
	if got := put("v1", image).Header().Get("OCI-Subject"); got != "" {
		t.Fatalf("manifest without a subject got OCI-Subject %q", got)
	}
	target := base + "referrers/" + subject
	_, listed := listReferrers(t, handler, "reader", target)
	if want := []string{oci.DigestOf([]byte(sbom))}; !slices.Equal(digests(listed), want) || listed[0].ArtifactType != "application/spdx+json" || listed[0].Annotations["org.opencontainers.image.title"] != "sbom" {
		t.Fatalf("referrers = %+v; want only the SBOM with its artifact type and annotations", listed)
	}
	// The list is now cached; a push through the gateway must still show up at once,
	// and the artifact type falls back to the config media type.
	put(oci.DigestOf([]byte(signature)), signature)
	put("sha256-"+strings.TrimPrefix(oci.DigestOf([]byte(hidden)), "sha256:"), hidden)
	_, listed = listReferrers(t, handler, "reader", target)
	if len(listed) != 3 || listed[1].ArtifactType != "application/vnd.example.signature" {
		t.Fatalf("referrers after pushes = %+v", listed)
	}
	filtered, listed := listReferrers(t, handler, "reader", target+"?artifactType=application/spdx%2Bjson")
	if filtered.Header().Get("OCI-Filters-Applied") != "artifactType" || !slices.Equal(digests(listed), []string{oci.DigestOf([]byte(sbom)), oci.DigestOf([]byte(hidden))}) {
		t.Fatalf("filtered referrers = %v %v", filtered.Header(), digests(listed))
	}
	if _, listed = listReferrers(t, handler, "limited", target); slices.Contains(digests(listed), oci.DigestOf([]byte(hidden))) || len(listed) != 2 {
		t.Fatalf("limited referrers = %v; want the hidden referrer left out", digests(listed))
	}
	if response := send(handler, "outsider", http.MethodGet, target, ""); response.Code != http.StatusForbidden {
		t.Fatalf("outsider referrers = %d; want 403", response.Code)
	}
	if response := send(handler, "reader", http.MethodGet, base+"referrers/v1", ""); response.Code != http.StatusBadRequest {
		t.Fatalf("tag subject = %d; want 400", response.Code)
	}
	if _, listed = listReferrers(t, handler, "reader", base+"referrers/"+oci.DigestOf([]byte("unknown"))); len(listed) != 0 {
		t.Fatalf("unknown subject referrers = %v; want an empty list, not 404", listed)
	}
	// Referrers are ordinary index.json entries, so OCI layout tools see them too.
	index, _, err := storage.ReadAll(t.Context(), objects, "apps/hello/index.json")
	if err != nil || !strings.Contains(string(index), oci.DigestOf([]byte(signature))) {
		t.Fatalf("index.json = %s, %v", index, err)
	}
	// A list read before a delete must not be cached after it. Re-pushing a
	// referrer drops the cached list, so the next read reaches the backend.
	put(oci.DigestOf([]byte(hidden)), hidden)
	gated.gate = make(chan struct{})
	stale := make(chan []oci.Descriptor)
	go func() {
		_, listed := listReferrers(t, handler, "reader", target)
		stale <- listed
	}()
	<-gated.read
	if response := send(handler, "writer", http.MethodDelete, base+"manifests/"+oci.DigestOf([]byte(signature)), ""); response.Code != http.StatusAccepted {
		t.Fatalf("delete referrer = %d", response.Code)
	}
	close(gated.gate)
	if listed := <-stale; len(listed) != 3 {
		t.Fatalf("in-flight referrers = %v; want the list it read", digests(listed))
	}
	gated.gate = nil
	if _, listed = listReferrers(t, handler, "reader", target); slices.Contains(digests(listed), oci.DigestOf([]byte(signature))) || len(listed) != 2 {
		t.Fatalf("referrers after delete = %v; want the deleted signature gone", digests(listed))
	}
}

// TestRegistryUpstreamReferrers covers proxying to an upstream registry: a
// supporting upstream's pages are joined and filtered and its OCI-Subject is
// passed on; an upstream without the API yields 404 and no OCI-Subject, so
// clients fall back to the referrers tag schema.
func TestRegistryUpstreamReferrers(t *testing.T) {
	subject := oci.DigestOf([]byte("subject"))
	pages := []string{
		`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"` + oci.DigestOf([]byte("a")) + `","size":1,"artifactType":"application/spdx+json"}]}`,
		`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"` + oci.DigestOf([]byte("b")) + `","size":1,"artifactType":"application/vnd.example.signature"}]}`,
	}
	for _, supported := range []bool{true, false} {
		t.Run(fmt.Sprintf("supported=%t", supported), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				switch {
				case strings.Contains(request.URL.Path, "/referrers/") && supported:
					page := 0
					if request.URL.Query().Get("page") == "2" {
						page = 1
					} else {
						response.Header().Set("Link", `<`+request.URL.Path+`?page=2>; rel="next"`)
					}
					response.Header().Set("Content-Type", oci.MediaTypeOCIIndex)
					_, _ = response.Write([]byte(pages[page]))
				case request.Method == http.MethodPut:
					body, _ := io.ReadAll(request.Body)
					if supported {
						response.Header().Set("OCI-Subject", subject)
					}
					response.Header().Set("Docker-Content-Digest", oci.DigestOf(body))
					response.WriteHeader(http.StatusCreated)
				default:
					response.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(server.Close)
			compiled, err := policy.CompileRegistry([]v1alpha1.RegistryAuthorizationRule{{Name: "all", Operations: []string{"registry.pull", "registry.create"}, Allow: "true"}})
			if err != nil {
				t.Fatal(err)
			}
			registry := routing.NewRegistry()
			registry.Publish(&routing.Snapshot{Registries: map[string]*routing.RegistrySource{"agents/zot": {
				Namespace: "agents", Name: "zot", CacheBucket: "registry/agents/zot", Policy: compiled,
				Provider: oci.NewUpstream(oci.UpstreamConfig{Origin: server.URL, InsecureOrigins: []string{server.URL}}),
				Backend:  v1alpha1.RegistryBackend{Provider: "registry", Endpoint: server.URL},
				Capacity: 1 << 20, TTL: time.Minute, Requests: registry.RequestGate("registry/agents/zot"), ProviderRequests: routing.NewRequestGate(),
			}}})
			cache, err := objectcache.Open(t.TempDir(), 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			handler := auth.New(tokenReviewer{}, "sourcegateway.dev").Middleware(newRegistryHandler(registry, slog.New(slog.DiscardHandler), t.TempDir(), cache, 1<<20))
			referrer := testManifest("application/vnd.oci.empty.v1+json", "application/spdx+json", subject, "sbom")
			pushed := send(handler, "writer", http.MethodPut, "/v2/agents/zot/apps/hello/manifests/"+oci.DigestOf([]byte(referrer)), referrer)
			if pushed.Code != http.StatusCreated || (pushed.Header().Get("OCI-Subject") == subject) != supported {
				t.Fatalf("push = %d OCI-Subject %q; want it only from a supporting upstream", pushed.Code, pushed.Header().Get("OCI-Subject"))
			}
			target := "/v2/agents/zot/apps/hello/referrers/" + subject + "?artifactType=application/vnd.example.signature"
			if !supported {
				if response := send(handler, "reader", http.MethodGet, target, ""); response.Code != http.StatusNotFound {
					t.Fatalf("referrers on an upstream without the API = %d; want 404", response.Code)
				}
				return
			}
			response, listed := listReferrers(t, handler, "reader", target)
			if response.Header().Get("OCI-Filters-Applied") != "artifactType" || !slices.Equal(digests(listed), []string{oci.DigestOf([]byte("b"))}) {
				t.Fatalf("filtered upstream referrers = %v %v; want the signature from page 2", response.Header(), digests(listed))
			}
		})
	}
}
