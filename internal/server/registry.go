// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sourcegateway/sourcegateway/internal/auth"
	"github.com/sourcegateway/sourcegateway/internal/objectcache"
	"github.com/sourcegateway/sourcegateway/internal/objectstore"
	"github.com/sourcegateway/sourcegateway/internal/oci"
	"github.com/sourcegateway/sourcegateway/internal/policy"
	"github.com/sourcegateway/sourcegateway/internal/routing"
)

const (
	// cachedForever keeps digest-addressed content until capacity evicts it.
	cachedForever = time.Duration(math.MaxInt64)
	// uploadIdleTimeout expires abandoned blob upload sessions.
	uploadIdleTimeout = time.Hour
	// maximumUploads bounds concurrent upload sessions, and
	// maximumUploadsPerPrincipal keeps one principal from taking all of them.
	maximumUploads             = 1024
	maximumUploadsPerPrincipal = 32
	// maximumTagEntries bounds the mutable tag cache.
	maximumTagEntries = 1 << 16
	// registryTransferTimeout bounds one registry request that moves blob data.
	registryTransferTimeout = 30 * time.Minute
	// dockerHubOrigin is Docker Hub's Distribution API origin.
	dockerHubOrigin = "https://registry-1.docker.io"
)

var (
	uploadIDPattern     = regexp.MustCompile(`^[a-f0-9]{32}$`)
	contentRangePattern = regexp.MustCompile(`^(?:bytes[ =])?(\d+)-(\d+)$`)
)

// registryHandler serves the OCI Distribution API for ContainerRegistry resources.
type registryHandler struct {
	registry    *routing.Registry
	logger      *slog.Logger
	tmpDir      string
	cache       *objectcache.Cache
	maxBlobSize int64
	locks       *objectLocks
	tags        *ttlCache[oci.Descriptor]
	referrers   *ttlCache[[]oci.Descriptor]
	uploads     *uploadStore
}

// newRegistryHandler creates a registry handler that stages data under tmpDir.
func newRegistryHandler(registry *routing.Registry, logger *slog.Logger, tmpDir string, cache *objectcache.Cache, maxBlobSize int64) *registryHandler {
	return &registryHandler{
		registry: registry, logger: logger, tmpDir: tmpDir, cache: cache, maxBlobSize: maxBlobSize,
		locks: newObjectLocks(), tags: newTTLCache[oci.Descriptor](), referrers: newTTLCache[[]oci.Descriptor](),
		uploads: &uploadStore{sessions: make(map[string]*uploadSession)},
	}
}

// registryRequest is one routed registry API call.
type registryRequest struct {
	source     *routing.RegistrySource
	prefix     string // "<namespace>/<name>", the part of client repository names that Source Gateway strips.
	repository string // Repository name at the backend.
	reference  string // Tag, digest, or upload ID.
}

// ServeHTTP routes /v2/<namespace>/<name>/<repository>/... to a registry backend.
func (h *registryHandler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	setTransferDeadline(response, request, registryTransferTimeout)
	response.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	path := request.URL.Path
	if path == "/v2" || path == "/v2/" {
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			writeRegistryError(response, http.StatusMethodNotAllowed, "UNSUPPORTED", "the operation is unsupported")
			return
		}
		response.Header().Set("Content-Type", "application/json")
		response.WriteHeader(http.StatusOK)
		if request.Method == http.MethodGet {
			_, _ = response.Write([]byte("{}\n"))
		}
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(path, "/v2/"), "/", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		writeRegistryError(response, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}
	prefix := parts[0] + "/" + parts[1]
	kind, repository, reference, ok := splitRegistryRoute(parts[2])
	if !ok || !oci.ValidRepository(repository) {
		writeRegistryError(response, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}
	source, release, found := h.acquireSource(prefix)
	if !found {
		writeRegistryError(response, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known to registry")
		return
	}
	if release == nil {
		writeRegistryError(response, http.StatusServiceUnavailable, "UNAVAILABLE", "registry is being reconfigured")
		return
	}
	defer release()
	routed := registryRequest{source: source, prefix: prefix, repository: repository, reference: reference}
	switch kind {
	case "tags":
		h.tagsList(response, request, routed)
	case "manifests":
		h.manifests(response, request, routed)
	case "uploads":
		h.blobUploads(response, request, routed)
	case "blobs":
		h.blobs(response, request, routed)
	case "referrers":
		h.listReferrers(response, request, routed)
	}
}

// splitRegistryRoute separates a repository from its terminal API route.
func splitRegistryRoute(rest string) (kind, repository, reference string, ok bool) {
	if repository, found := strings.CutSuffix(rest, "/tags/list"); found {
		return "tags", repository, "", true
	}
	if repository, found := strings.CutSuffix(rest, "/blobs/uploads"); found {
		return "uploads", repository, "", true
	}
	// The route is the last marker, so repository components may reuse route words.
	// "/blobs/uploads/" comes first so it wins its tie with "/blobs/".
	kind, at, length := "", 0, 0
	for _, route := range []struct{ marker, kind string }{{"/blobs/uploads/", "uploads"}, {"/manifests/", "manifests"}, {"/blobs/", "blobs"}, {"/referrers/", "referrers"}} {
		if index := strings.LastIndex(rest, route.marker); index > at {
			kind, at, length = route.kind, index, len(route.marker)
		}
	}
	if kind == "" {
		return "", "", "", false
	}
	reference = rest[at+length:]
	if strings.Contains(reference, "/") || reference == "" && kind != "uploads" {
		return "", "", "", false
	}
	return kind, rest[:at], reference, true
}

// acquireSource loads a routed registry and holds its request gate and provider until release is called.
// found is false for an unknown registry, and release is nil when it is draining.
func (h *registryHandler) acquireSource(key string) (source *routing.RegistrySource, release func(), found bool) {
	for range 3 {
		source = h.registry.Load().Registries[key]
		if source == nil {
			return nil, nil, false
		}
		releaseSource, acquired := source.Requests.Acquire()
		if !acquired {
			return source, nil, true
		}
		releaseProvider, acquired := source.ProviderRequests.Acquire()
		if acquired {
			return source, func() { releaseProvider(); releaseSource() }, true
		}
		releaseSource()
	}
	return source, nil, true
}

// allowed evaluates and audits one registry authorization decision. Like
// object keys, repository names, tags, and digests stay out of audit logs.
func (h *registryHandler) allowed(request *http.Request, routed registryRequest, decision policy.Request) bool {
	identity, _ := auth.IdentityFromContext(request.Context())
	source := routed.source
	allowed, matched, err := evaluate(identity, routed, decision)
	reason := "no matching rule"
	if err != nil {
		reason = "evaluation failure"
	} else if allowed {
		reason = "matched"
	}
	h.logger.Info("authorization decision", append(identityAttributes(identity), "source_namespace", source.Namespace, "source_name", source.Name,
		"operation", decision.Operation, "policy_revision", source.Policy.Revision(), "allowed", allowed, "reason", reason, "matched_rules", matched)...)
	return allowed && err == nil
}

// evaluate checks one registry operation against the source's rules without auditing it.
func evaluate(identity auth.Identity, routed registryRequest, decision policy.Request) (bool, []string, error) {
	account, user := policySubjects(identity)
	decision.Repository = routed.repository
	return routed.source.Policy.Authorize(account, user, decision)
}

// authorizer adapts policy evaluation to the backend's manifest push callback,
// which supplies the operation and the tag's previous digest.
func (h *registryHandler) authorizer(request *http.Request, routed registryRequest, push policy.Request) oci.Authorizer {
	return func(operation, previousDigest string) error {
		push.Operation, push.PreviousDigest = operation, previousDigest
		if !h.allowed(request, routed, push) {
			return oci.ErrDenied
		}
		return nil
	}
}

// deny writes the standard authorization failure.
func deny(response http.ResponseWriter) {
	writeRegistryError(response, http.StatusForbidden, "DENIED", "requested access to the resource is denied")
}

// backendError maps backend failures to a small redacted OCI error vocabulary.
func (h *registryHandler) backendError(response http.ResponseWriter, err error, notFoundCode string) {
	status, code, message := http.StatusServiceUnavailable, "UNAVAILABLE", "the registry backend is unavailable"
	switch {
	case errors.Is(err, oci.ErrNotFound):
		status, code, message = http.StatusNotFound, notFoundCode, "the requested content is unknown"
	case errors.Is(err, oci.ErrDenied):
		status, code, message = http.StatusForbidden, "DENIED", "requested access to the resource is denied"
	case errors.Is(err, oci.ErrManifestInvalid):
		status, code, message = http.StatusBadRequest, "MANIFEST_INVALID", "manifest invalid"
	case errors.Is(err, oci.ErrManifestBlobUnknown):
		status, code, message = http.StatusBadRequest, "MANIFEST_BLOB_UNKNOWN", "manifest references unknown content"
	case errors.Is(err, oci.ErrDigestInvalid):
		status, code, message = http.StatusBadGateway, "DIGEST_INVALID", "the backend returned content that does not match its digest"
	case errors.Is(err, oci.ErrUnsupported):
		status, code, message = http.StatusMethodNotAllowed, "UNSUPPORTED", "the backend does not support this operation"
	case errors.Is(err, context.DeadlineExceeded):
		status = http.StatusGatewayTimeout
	}
	h.logger.Warn("registry backend request failed", "class", code, "status", status)
	writeRegistryError(response, status, code, message)
}

// tagsList serves a repository's tags with n/last pagination.
func (h *registryHandler) tagsList(response http.ResponseWriter, request *http.Request, routed registryRequest) {
	if request.Method != http.MethodGet {
		writeRegistryError(response, http.StatusMethodNotAllowed, "UNSUPPORTED", "the operation is unsupported")
		return
	}
	if !h.allowed(request, routed, policy.Request{Operation: oci.OperationPull}) {
		deny(response)
		return
	}
	ctx, cancel := providerContext(request)
	defer cancel()
	tags, err := routed.source.Provider.Tags(ctx, routed.repository)
	if err != nil {
		h.backendError(response, err, "NAME_UNKNOWN")
		return
	}
	query := request.URL.Query()
	if last := query.Get("last"); last != "" {
		position := sort.SearchStrings(tags, last)
		if position < len(tags) && tags[position] == last {
			position++
		}
		tags = tags[position:]
	}
	if raw := query.Get("n"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 0 {
			writeRegistryError(response, http.StatusBadRequest, "PAGINATION_NUMBER_INVALID", "invalid number of results requested")
			return
		}
		if limit < len(tags) {
			tags = tags[:limit]
			if limit > 0 {
				next := url.Values{"n": {raw}, "last": {tags[limit-1]}}
				response.Header().Set("Link", fmt.Sprintf(`</v2/%s/%s/tags/list?%s>; rel="next"`, routed.prefix, routed.repository, next.Encode()))
			}
		}
	}
	if tags == nil {
		tags = []string{}
	}
	response.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(response).Encode(struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}{Name: routed.prefix + "/" + routed.repository, Tags: tags})
}

// manifests dispatches manifest reads, writes, and deletes.
func (h *registryHandler) manifests(response http.ResponseWriter, request *http.Request, routed registryRequest) {
	_, _, isDigest := oci.ParseDigest(routed.reference)
	if !isDigest && !oci.ValidTag(routed.reference) {
		code := "TAG_INVALID"
		if strings.Contains(routed.reference, ":") {
			code = "DIGEST_INVALID"
		}
		writeRegistryError(response, http.StatusBadRequest, code, "manifest reference is invalid")
		return
	}
	tag, digest := routed.reference, ""
	if isDigest {
		tag, digest = "", routed.reference
	}
	switch request.Method {
	case http.MethodGet, http.MethodHead:
		h.getManifest(response, request, routed, tag, digest)
	case http.MethodPut:
		h.putManifest(response, request, routed, tag, digest)
	case http.MethodDelete:
		h.deleteManifest(response, request, routed, tag, digest)
	default:
		writeRegistryError(response, http.StatusMethodNotAllowed, "UNSUPPORTED", "the operation is unsupported")
	}
}

// getManifest resolves a tag through the TTL cache and serves digest content from the cache.
func (h *registryHandler) getManifest(response http.ResponseWriter, request *http.Request, routed registryRequest, tag, digest string) {
	if !h.allowed(request, routed, policy.Request{Operation: oci.OperationPull, Tag: tag, Digest: digest}) {
		deny(response)
		return
	}
	ctx, cancel := providerContext(request)
	defer cancel()
	descriptor := oci.Descriptor{Digest: digest}
	var body []byte
	if tag != "" {
		var err error
		descriptor, body, err = h.resolveTag(ctx, routed, tag)
		if err != nil {
			h.backendError(response, err, "MANIFEST_UNKNOWN")
			return
		}
	}
	if body == nil {
		var err error
		descriptor, body, err = h.manifestContent(ctx, routed, descriptor)
		if err != nil {
			h.backendError(response, err, "MANIFEST_UNKNOWN")
			return
		}
	}
	response.Header().Set("Content-Type", descriptor.MediaType)
	response.Header().Set("Docker-Content-Digest", descriptor.Digest)
	response.Header().Set("ETag", `"`+descriptor.Digest+`"`)
	response.Header().Set("Content-Length", strconv.Itoa(len(body)))
	response.WriteHeader(http.StatusOK)
	if request.Method == http.MethodGet {
		_, _ = response.Write(body)
	}
}

// resolveTag returns a fresh cached tag target or revalidates it with the backend.
func (h *registryHandler) resolveTag(ctx context.Context, routed registryRequest, tag string) (oci.Descriptor, []byte, error) {
	key := tagKey(routed.source.CacheBucket, routed.repository, tag)
	descriptor, generation, ok := h.tags.get(key)
	if ok {
		return descriptor, nil, nil
	}
	descriptor, body, err := routed.source.Provider.ResolveTag(ctx, routed.repository, tag)
	if err != nil {
		return oci.Descriptor{}, nil, err
	}
	if body != nil {
		h.storeBytes(routed, manifestKey(routed.repository, descriptor.Digest), body)
	}
	h.tags.fill(generation, key, descriptor, routed.source.TTL)
	return descriptor, body, nil
}

// listReferrers serves the OCI 1.1 referrers API. Listing needs pull access
// to the subject, and each referrer is listed only when it may be pulled too.
// The artifactType filter is applied here even when the backend could filter,
// so the cached list serves every filter.
func (h *registryHandler) listReferrers(response http.ResponseWriter, request *http.Request, routed registryRequest) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		writeRegistryError(response, http.StatusMethodNotAllowed, "UNSUPPORTED", "the operation is unsupported")
		return
	}
	digest := routed.reference
	if _, _, ok := oci.ParseDigest(digest); !ok {
		writeRegistryError(response, http.StatusBadRequest, "DIGEST_INVALID", "referrers subject must be a digest")
		return
	}
	if !h.allowed(request, routed, policy.Request{Operation: oci.OperationPull, Digest: digest}) {
		deny(response)
		return
	}
	ctx, cancel := providerContext(request)
	defer cancel()
	key := tagKey(routed.source.CacheBucket, routed.repository, digest)
	referrers, generation, cached := h.referrers.get(key)
	if !cached {
		var err error
		referrers, err = routed.source.Provider.Referrers(ctx, routed.repository, digest)
		if errors.Is(err, oci.ErrUnsupported) {
			// A 404 tells clients to fall back to the referrers tag schema.
			writeRegistryError(response, http.StatusNotFound, "UNSUPPORTED", "the backend does not support the referrers API")
			return
		}
		if err != nil {
			h.backendError(response, err, "MANIFEST_UNKNOWN")
			return
		}
		h.referrers.fill(generation, key, referrers, routed.source.TTL)
	}
	artifactType := request.URL.Query().Get("artifactType")
	identity, _ := auth.IdentityFromContext(request.Context())
	listed := []oci.Descriptor{}
	for _, referrer := range referrers {
		if artifactType != "" && referrer.ArtifactType != artifactType {
			continue
		}
		if allowed, _, err := evaluate(identity, routed, policy.Request{Operation: oci.OperationPull, Digest: referrer.Digest}); allowed && err == nil {
			listed = append(listed, referrer)
		}
	}
	body, err := json.Marshal(struct {
		SchemaVersion int              `json:"schemaVersion"`
		MediaType     string           `json:"mediaType"`
		Manifests     []oci.Descriptor `json:"manifests"`
	}{SchemaVersion: 2, MediaType: oci.MediaTypeOCIIndex, Manifests: listed})
	if err != nil {
		h.backendError(response, err, "MANIFEST_UNKNOWN")
		return
	}
	if artifactType != "" {
		response.Header().Set("OCI-Filters-Applied", "artifactType")
	}
	response.Header().Set("Content-Type", oci.MediaTypeOCIIndex)
	response.Header().Set("Content-Length", strconv.Itoa(len(body)))
	response.WriteHeader(http.StatusOK)
	if request.Method == http.MethodGet {
		_, _ = response.Write(body)
	}
}

// manifestKey caches published manifests apart from blobs, so content uploaded
// through the blob API is never served as a manifest without the backend.
func manifestKey(repository, digest string) string {
	return repository + "/manifests/" + digest
}

// manifestContent reads an immutable manifest from the cache or the backend.
func (h *registryHandler) manifestContent(ctx context.Context, routed registryRequest, descriptor oci.Descriptor) (oci.Descriptor, []byte, error) {
	key := manifestKey(routed.repository, descriptor.Digest)
	if path, _, ok := h.cache.Get(routed.source.CacheBucket, key, cachedForever); ok {
		content, err := os.ReadFile(path) // #nosec G304 -- the cache returns an internally derived path.
		if err == nil && len(content) <= oci.MaxManifestSize {
			mediaType := oci.DetectMediaType(content)
			if mediaType == "" {
				mediaType = descriptor.MediaType
			}
			if oci.IsManifestMediaType(mediaType) {
				return oci.Descriptor{MediaType: mediaType, Digest: descriptor.Digest, Size: int64(len(content))}, content, nil
			}
		}
	}
	fetched, content, err := routed.source.Provider.Manifest(ctx, routed.repository, descriptor.Digest)
	if err != nil {
		return oci.Descriptor{}, nil, err
	}
	h.storeBytes(routed, key, content)
	return fetched, content, nil
}

// storeBytes admits small verified content to the registry's cache partition.
func (h *registryHandler) storeBytes(routed registryRequest, key string, content []byte) {
	temporary, err := os.CreateTemp(h.tmpDir, "registry-*")
	if err != nil {
		return
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	_, writeErr := temporary.Write(content)
	if errors.Join(writeErr, temporary.Close()) != nil {
		return
	}
	h.admit(routed, key, name, int64(len(content)))
}

// admit copies a verified staged file into the cache when capacity allows.
func (h *registryHandler) admit(routed registryRequest, key, path string, size int64) {
	release, err := h.cache.Reserve(routed.source.CacheBucket, size, routed.source.Capacity)
	if err != nil {
		return
	}
	defer release()
	_ = h.cache.Store(routed.source.CacheBucket, key, path, objectstore.ObjectInfo{Key: key, Size: size, LastModified: time.Now()})
}

// putManifest verifies and publishes a manifest through the backend's authorization callback.
func (h *registryHandler) putManifest(response http.ResponseWriter, request *http.Request, routed registryRequest, tag, digest string) {
	body, err := io.ReadAll(io.LimitReader(request.Body, oci.MaxManifestSize+1))
	if err != nil {
		writeRegistryError(response, http.StatusBadRequest, "MANIFEST_INVALID", "manifest could not be read")
		return
	}
	if len(body) > oci.MaxManifestSize {
		writeRegistryError(response, http.StatusRequestEntityTooLarge, "SIZE_INVALID", "manifest is too large")
		return
	}
	mediaType, _, _ := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if !oci.IsManifestMediaType(mediaType) {
		mediaType = oci.DetectMediaType(body)
	}
	if !oci.IsManifestMediaType(mediaType) {
		writeRegistryError(response, http.StatusBadRequest, "MANIFEST_INVALID", "manifest media type is unsupported")
		return
	}
	if digest == "" {
		digest = oci.DigestOf(body)
	} else if !oci.Matches(digest, body) {
		writeRegistryError(response, http.StatusBadRequest, "DIGEST_INVALID", "manifest does not match its digest")
		return
	}
	descriptor := oci.Descriptor{MediaType: mediaType, Digest: digest, Size: int64(len(body))}
	ctx, cancel := transferContext(request)
	defer cancel()
	// A digest-only push changes no tag, so only tag pushes need the upstream lock.
	unlock := func() {}
	if tag != "" {
		unlock = h.lockUpstreamRepository(routed)
	}
	subject, artifactType := oci.Artifact(body)
	push := policy.Request{Tag: tag, Digest: digest, Subject: subject, ArtifactType: artifactType}
	indexedSubject, err := routed.source.Provider.PutManifest(ctx, routed.repository, tag, descriptor, body, h.authorizer(request, routed, push))
	if err == nil {
		if tag != "" {
			h.tags.put(tagKey(routed.source.CacheBucket, routed.repository, tag), descriptor, routed.source.TTL)
		}
		// Drop the subject's referrers list even when the backend did not index
		// it, since an upstream may still list the new referrer.
		if subject != "" {
			h.referrers.invalidate(routed.source.CacheBucket, routed.repository)
		}
	}
	unlock()
	if err != nil {
		if errors.Is(err, oci.ErrDigestInvalid) {
			writeRegistryError(response, http.StatusBadRequest, "DIGEST_INVALID", "manifest does not match its digest")
			return
		}
		h.backendError(response, err, "NAME_UNKNOWN")
		return
	}
	h.storeBytes(routed, manifestKey(routed.repository, digest), body)
	if indexedSubject != "" {
		response.Header().Set("OCI-Subject", indexedSubject)
	}
	response.Header().Set("Location", "/v2/"+routed.prefix+"/"+routed.repository+"/manifests/"+digest)
	response.Header().Set("Docker-Content-Digest", digest)
	response.WriteHeader(http.StatusCreated)
}

// deleteManifest removes a tag or manifest and drops cached views of it.
func (h *registryHandler) deleteManifest(response http.ResponseWriter, request *http.Request, routed registryRequest, tag, digest string) {
	if !h.allowed(request, routed, policy.Request{Operation: oci.OperationDelete, Tag: tag, Digest: digest}) {
		deny(response)
		return
	}
	ctx, cancel := providerContext(request)
	defer cancel()
	// Deleting a digest untags every tag that names it, so deletes always take the repository lock.
	unlock := h.lockUpstreamRepository(routed)
	err := routed.source.Provider.DeleteManifest(ctx, routed.repository, routed.reference)
	if err == nil {
		h.tags.invalidate(routed.source.CacheBucket, routed.repository)
		h.referrers.invalidate(routed.source.CacheBucket, routed.repository)
		if digest != "" {
			h.cache.Remove(routed.source.CacheBucket, manifestKey(routed.repository, digest))
		}
	}
	unlock()
	if err != nil {
		h.backendError(response, err, "MANIFEST_UNKNOWN")
		return
	}
	response.WriteHeader(http.StatusAccepted)
}

// lockUpstreamRepository serializes tag mutations of one upstream repository
// across every ContainerRegistry in this process that names it.
// Distribution has no conditional writes, so the tag check, authorization, PUT
// or DELETE, and cache invalidation must not interleave with another request's.
// Bucket backends need no lock: they re-authorize inside each conditional write.
func (h *registryHandler) lockUpstreamRepository(routed registryRequest) func() {
	if routed.source.Backend.Provider != "registry" {
		return func() {}
	}
	return h.locks.lockMany("upstream", []string{upstreamTarget(routed.source.Backend.Endpoint, routed.repository)})
}

// upstreamTarget names an upstream repository so that aliases share one lock.
// Endpoints are already normalized origins (lowercase, no default port); Docker
// Hub also serves official images both with and without the library/ prefix.
func upstreamTarget(origin, repository string) string {
	if origin == dockerHubOrigin && !strings.Contains(repository, "/") {
		repository = "library/" + repository
	}
	return origin + "/" + repository
}

// blobs dispatches blob reads and deletes.
func (h *registryHandler) blobs(response http.ResponseWriter, request *http.Request, routed registryRequest) {
	if _, _, ok := oci.ParseDigest(routed.reference); !ok {
		writeRegistryError(response, http.StatusBadRequest, "DIGEST_INVALID", "blob digest is invalid")
		return
	}
	switch request.Method {
	case http.MethodGet, http.MethodHead:
		h.getBlob(response, request, routed)
	case http.MethodDelete:
		if !h.allowed(request, routed, policy.Request{Operation: oci.OperationDelete, Digest: routed.reference}) {
			deny(response)
			return
		}
		ctx, cancel := providerContext(request)
		defer cancel()
		if err := routed.source.Provider.DeleteBlob(ctx, routed.repository, routed.reference); err != nil {
			h.backendError(response, err, "BLOB_UNKNOWN")
			return
		}
		h.cache.Remove(routed.source.CacheBucket, oci.BlobKey(routed.repository, routed.reference))
		response.WriteHeader(http.StatusAccepted)
	default:
		writeRegistryError(response, http.StatusMethodNotAllowed, "UNSUPPORTED", "the operation is unsupported")
	}
}

// getBlob serves a blob from the verified cache, filling it once per digest on a miss.
func (h *registryHandler) getBlob(response http.ResponseWriter, request *http.Request, routed registryRequest) {
	digest := routed.reference
	if !h.allowed(request, routed, policy.Request{Operation: oci.OperationPull, Digest: digest}) {
		deny(response)
		return
	}
	key := oci.BlobKey(routed.repository, digest)
	if h.serveCached(response, request, routed, key, digest) {
		return
	}
	if request.Method == http.MethodHead {
		ctx, cancel := providerContext(request)
		defer cancel()
		size, err := routed.source.Provider.StatBlob(ctx, routed.repository, digest)
		if err != nil {
			h.backendError(response, err, "BLOB_UNKNOWN")
			return
		}
		setBlobHeaders(response, digest)
		if size >= 0 {
			response.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		}
		response.WriteHeader(http.StatusOK)
		return
	}
	// Coalesce concurrent misses: later requests wait for the fetch and then
	// hit the cache. The lock is released before streaming, so waiters do not
	// queue behind one client's download; an open file survives eviction.
	unlock := h.locks.lockMany(routed.source.CacheBucket, []string{key})
	file := h.openCached(routed, key)
	if file == nil {
		ctx, cancel := context.WithTimeout(request.Context(), registryTransferTimeout)
		defer cancel()
		path, err := h.fetchBlob(ctx, routed, digest)
		if err != nil {
			unlock()
			h.backendError(response, err, "BLOB_UNKNOWN")
			return
		}
		defer func() { _ = os.Remove(path) }()
		if info, statErr := os.Stat(path); statErr == nil {
			h.admit(routed, key, path, info.Size())
		}
		if file, err = os.Open(path); err != nil { // #nosec G304 -- fetchBlob staged this file.
			unlock()
			h.backendError(response, err, "BLOB_UNKNOWN")
			return
		}
	}
	unlock()
	defer func() { _ = file.Close() }()
	serveBlob(response, request, file, digest)
}

// serveCached serves a cached blob and reports whether it did.
func (h *registryHandler) serveCached(response http.ResponseWriter, request *http.Request, routed registryRequest, key, digest string) bool {
	file := h.openCached(routed, key)
	if file == nil {
		return false
	}
	defer func() { _ = file.Close() }()
	serveBlob(response, request, file, digest)
	return true
}

// openCached opens a cached blob, or returns nil when it is not cached.
func (h *registryHandler) openCached(routed registryRequest, key string) *os.File {
	path, _, ok := h.cache.Get(routed.source.CacheBucket, key, cachedForever)
	if !ok {
		return nil
	}
	file, err := os.Open(path) // #nosec G304 -- the cache returns an internally derived path.
	if err != nil {
		return nil
	}
	return file
}

// fetchBlob stages a backend blob locally after verifying its size and digest.
func (h *registryHandler) fetchBlob(ctx context.Context, routed registryRequest, digest string) (string, error) {
	body, size, err := routed.source.Provider.Blob(ctx, routed.repository, digest)
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	if h.maxBlobSize > 0 && size > h.maxBlobSize {
		return "", fmt.Errorf("blob exceeds maxBlobSize")
	}
	temporary, err := os.CreateTemp(h.tmpDir, "registry-blob-*")
	if err != nil {
		return "", err
	}
	name := temporary.Name()
	digester, _ := oci.NewDigester(digest)
	reader := body
	if h.maxBlobSize > 0 {
		reader = io.NopCloser(io.LimitReader(body, h.maxBlobSize+1))
	}
	written, copyErr := io.Copy(io.MultiWriter(temporary, digester), reader)
	closeErr := temporary.Close()
	_, encoded, _ := oci.ParseDigest(digest)
	switch {
	case errors.Join(copyErr, closeErr) != nil:
		err = errors.Join(copyErr, closeErr)
	case size >= 0 && written != size, h.maxBlobSize > 0 && written > h.maxBlobSize:
		err = errors.New("blob size does not match")
	case hex.EncodeToString(digester.Sum(nil)) != encoded:
		err = oci.ErrDigestInvalid
	}
	if err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

// setBlobHeaders writes headers shared by blob responses.
func setBlobHeaders(response http.ResponseWriter, digest string) {
	response.Header().Set("Content-Type", "application/octet-stream")
	response.Header().Set("Docker-Content-Digest", digest)
	response.Header().Set("Accept-Ranges", "bytes")
	response.Header().Set("ETag", `"`+digest+`"`)
}

// serveBlob serves a verified local blob with Range and HEAD support.
func serveBlob(response http.ResponseWriter, request *http.Request, file *os.File, digest string) {
	setBlobHeaders(response, digest)
	http.ServeContent(response, request, "", time.Time{}, file)
}

// uploadOwner identifies the registry repository and principal an upload
// session belongs to; only the same owner may continue it.
type uploadOwner struct {
	prefix, repository, principal string
}

// uploadSession is one in-progress chunked blob upload staged on local disk.
type uploadSession struct {
	mu      sync.Mutex
	id      string
	owner   uploadOwner
	path    string
	size    int64
	updated time.Time
	done    bool
}

// uploadStore tracks upload sessions by ID.
type uploadStore struct {
	mu       sync.Mutex
	sessions map[string]*uploadSession
}

// create starts a session in directory, first expiring idle ones.
func (s *uploadStore) create(directory string, owner uploadOwner) (*uploadSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	owned := 0
	for id, session := range s.sessions {
		// updated is guarded by the session lock; a busy session is not idle.
		if !session.mu.TryLock() {
			continue
		}
		if time.Since(session.updated) > uploadIdleTimeout {
			session.done = true
			_ = os.Remove(session.path)
			delete(s.sessions, id)
		} else if session.owner.principal == owner.principal {
			owned++
		}
		session.mu.Unlock()
	}
	if len(s.sessions) >= maximumUploads || owned >= maximumUploadsPerPrincipal {
		return nil, errors.New("too many uploads")
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(random)
	path := filepath.Join(directory, "upload-"+id)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- path is derived from a random ID.
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	session := &uploadSession{id: id, owner: owner, path: path, updated: time.Now()}
	s.sessions[id] = session
	return session, nil
}

// lock returns the session with id, locked, when owner owns it, or nil.
func (s *uploadStore) lock(id string, owner uploadOwner) *uploadSession {
	s.mu.Lock()
	session := s.sessions[id]
	s.mu.Unlock()
	if session == nil || session.owner != owner {
		return nil
	}
	session.mu.Lock()
	if session.done {
		session.mu.Unlock()
		return nil
	}
	return session
}

// finish removes a locked session and its staged data.
func (s *uploadStore) finish(session *uploadSession) {
	session.done = true
	_ = os.Remove(session.path)
	s.mu.Lock()
	delete(s.sessions, session.id)
	s.mu.Unlock()
}

// blobUploads dispatches upload session operations.
func (h *registryHandler) blobUploads(response http.ResponseWriter, request *http.Request, routed registryRequest) {
	if routed.reference == "" {
		if request.Method != http.MethodPost {
			writeRegistryError(response, http.StatusMethodNotAllowed, "UNSUPPORTED", "the operation is unsupported")
			return
		}
		h.startUpload(response, request, routed)
		return
	}
	if !uploadIDPattern.MatchString(routed.reference) {
		writeRegistryError(response, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "blob upload unknown to registry")
		return
	}
	identity, _ := auth.IdentityFromContext(request.Context())
	session := h.uploads.lock(routed.reference, uploadOwner{routed.prefix, routed.repository, identity.Principal()})
	if session == nil {
		writeRegistryError(response, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "blob upload unknown to registry")
		return
	}
	defer session.mu.Unlock()
	switch request.Method {
	case http.MethodGet:
		h.uploadStatus(response, routed, session, http.StatusNoContent)
	case http.MethodPatch:
		if !h.appendUpload(response, request, session) {
			return
		}
		h.uploadStatus(response, routed, session, http.StatusAccepted)
	case http.MethodPut:
		h.completeUpload(response, request, routed, session)
	case http.MethodDelete:
		h.uploads.finish(session)
		response.WriteHeader(http.StatusNoContent)
	default:
		writeRegistryError(response, http.StatusMethodNotAllowed, "UNSUPPORTED", "the operation is unsupported")
	}
}

// startUpload mounts a blob, accepts a monolithic upload, or opens a session.
func (h *registryHandler) startUpload(response http.ResponseWriter, request *http.Request, routed registryRequest) {
	query := request.URL.Query()
	if mount := query.Get("mount"); mount != "" {
		if h.mountBlob(response, request, routed, mount, query.Get("from")) {
			return
		}
	}
	digest := query.Get("digest")
	if digest != "" {
		if _, _, ok := oci.ParseDigest(digest); !ok {
			writeRegistryError(response, http.StatusBadRequest, "DIGEST_INVALID", "blob digest is invalid")
			return
		}
	}
	if !h.allowed(request, routed, policy.Request{Operation: oci.OperationCreate, Digest: digest}) {
		deny(response)
		return
	}
	identity, _ := auth.IdentityFromContext(request.Context())
	session, err := h.uploads.create(h.tmpDir, uploadOwner{routed.prefix, routed.repository, identity.Principal()})
	if err != nil {
		writeRegistryError(response, http.StatusServiceUnavailable, "UNAVAILABLE", "upload could not be started")
		return
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if digest != "" {
		h.completeUpload(response, request, routed, session)
		return
	}
	h.uploadStatus(response, routed, session, http.StatusAccepted)
}

// mountBlob links a blob from another repository of the same registry and reports whether it responded.
func (h *registryHandler) mountBlob(response http.ResponseWriter, request *http.Request, routed registryRequest, digest, from string) bool {
	fromRepository, sameRegistry := strings.CutPrefix(from, routed.prefix+"/")
	if _, _, ok := oci.ParseDigest(digest); !ok || !sameRegistry || !oci.ValidRepository(fromRepository) {
		return false
	}
	fromRequest := routed
	fromRequest.repository = fromRepository
	if !h.allowed(request, fromRequest, policy.Request{Operation: oci.OperationPull, Digest: digest}) || !h.allowed(request, routed, policy.Request{Operation: oci.OperationCreate, Digest: digest}) {
		return false
	}
	ctx, cancel := providerContext(request)
	defer cancel()
	mounted, err := routed.source.Provider.MountBlob(ctx, routed.repository, fromRepository, digest)
	if err != nil || !mounted {
		return false
	}
	response.Header().Set("Location", "/v2/"+routed.prefix+"/"+routed.repository+"/blobs/"+digest)
	response.Header().Set("Docker-Content-Digest", digest)
	response.WriteHeader(http.StatusCreated)
	return true
}

// uploadStatus reports a session's location and received range.
func (h *registryHandler) uploadStatus(response http.ResponseWriter, routed registryRequest, session *uploadSession, status int) {
	end := session.size - 1
	if end < 0 {
		end = 0
	}
	response.Header().Set("Location", "/v2/"+routed.prefix+"/"+routed.repository+"/blobs/uploads/"+session.id)
	response.Header().Set("Range", fmt.Sprintf("0-%d", end))
	response.Header().Set("Docker-Upload-UUID", session.id)
	response.Header().Set("Content-Length", "0")
	response.WriteHeader(status)
}

// appendUpload appends a request body to a locked session and reports whether it succeeded.
func (h *registryHandler) appendUpload(response http.ResponseWriter, request *http.Request, session *uploadSession) bool {
	if value := request.Header.Get("Content-Range"); value != "" {
		start := int64(-1)
		if match := contentRangePattern.FindStringSubmatch(value); match != nil {
			start, _ = strconv.ParseInt(match[1], 10, 64)
		}
		if start != session.size {
			response.Header().Set("Range", fmt.Sprintf("0-%d", max(session.size-1, 0)))
			writeRegistryError(response, http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", "upload chunk is out of order")
			return false
		}
	}
	file, err := os.OpenFile(session.path, os.O_WRONLY|os.O_APPEND, 0o600) // #nosec G304 -- session paths are derived from random IDs.
	if err != nil {
		writeRegistryError(response, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "blob upload unknown to registry")
		return false
	}
	reader := io.Reader(request.Body)
	if h.maxBlobSize > 0 {
		reader = io.LimitReader(request.Body, h.maxBlobSize-session.size+1)
	}
	written, copyErr := io.Copy(file, reader)
	closeErr := file.Close()
	session.size += written
	session.updated = time.Now()
	if h.maxBlobSize > 0 && session.size > h.maxBlobSize {
		h.uploads.finish(session)
		writeRegistryError(response, http.StatusRequestEntityTooLarge, "SIZE_INVALID", "blob exceeds the maximum size")
		return false
	}
	if closeErr != nil {
		h.uploads.finish(session)
		writeRegistryError(response, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "upload could not be stored")
		return false
	}
	if copyErr != nil {
		// session.size counts only what reached the file, so a client whose
		// connection dropped can read the upload's status and resume.
		response.Header().Set("Range", fmt.Sprintf("0-%d", max(session.size-1, 0)))
		writeRegistryError(response, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "upload chunk was incomplete")
		return false
	}
	return true
}

// completeUpload appends any final chunk, verifies the digest, and commits the blob to the backend.
func (h *registryHandler) completeUpload(response http.ResponseWriter, request *http.Request, routed registryRequest, session *uploadSession) {
	digest := request.URL.Query().Get("digest")
	if _, _, ok := oci.ParseDigest(digest); !ok {
		writeRegistryError(response, http.StatusBadRequest, "DIGEST_INVALID", "blob digest is invalid")
		return
	}
	if !h.appendUpload(response, request, session) {
		return
	}
	defer h.uploads.finish(session)
	if !h.allowed(request, routed, policy.Request{Operation: oci.OperationCreate, Digest: digest}) {
		deny(response)
		return
	}
	if !fileMatches(session.path, digest) {
		writeRegistryError(response, http.StatusBadRequest, "DIGEST_INVALID", "uploaded content does not match its digest")
		return
	}
	file, err := os.Open(session.path)
	if err != nil {
		writeRegistryError(response, http.StatusInternalServerError, "UNKNOWN", "upload could not be read")
		return
	}
	ctx, cancel := context.WithTimeout(request.Context(), registryTransferTimeout)
	defer cancel()
	putErr := routed.source.Provider.PutBlob(ctx, routed.repository, digest, file, session.size)
	_ = file.Close()
	if putErr != nil {
		h.backendError(response, putErr, "BLOB_UNKNOWN")
		return
	}
	h.admit(routed, oci.BlobKey(routed.repository, digest), session.path, session.size)
	response.Header().Set("Location", "/v2/"+routed.prefix+"/"+routed.repository+"/blobs/"+digest)
	response.Header().Set("Docker-Content-Digest", digest)
	response.Header().Set("Content-Length", "0")
	response.WriteHeader(http.StatusCreated)
}

// fileMatches reports whether a staged file has digest.
func fileMatches(path, digest string) bool {
	file, err := os.Open(path) // #nosec G304 -- path is a staged upload.
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	digester, ok := oci.NewDigester(digest)
	if !ok {
		return false
	}
	if _, err := io.Copy(digester, file); err != nil {
		return false
	}
	_, encoded, _ := oci.ParseDigest(digest)
	return hex.EncodeToString(digester.Sum(nil)) == encoded
}

// ttlEntry is one cached view of mutable registry state.
type ttlEntry[V any] struct {
	value   V
	expires time.Time
}

// ttlCache holds tag resolutions or referrers lists until their registry's TTL
// elapses. Every invalidation advances its generation, so a lookup that read
// the backend before a write cannot cache what it read after the write.
type ttlCache[V any] struct {
	mu         sync.Mutex
	entries    map[string]ttlEntry[V]
	generation uint64
}

// newTTLCache creates an empty cache.
func newTTLCache[V any]() *ttlCache[V] {
	return &ttlCache[V]{entries: make(map[string]ttlEntry[V])}
}

// tagKey identifies a tag, or a referrers subject, within one registry cache partition.
func tagKey(bucket, repository, tag string) string {
	return bucket + "\x00" + repository + "\x00" + tag
}

// get returns a fresh value and the generation to fill a miss with.
func (c *ttlCache[V]) get(key string) (V, uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || time.Now().After(entry.expires) {
		delete(c.entries, key)
		var zero V
		return zero, c.generation, false
	}
	return entry.value, c.generation, true
}

// fill records a value read from the backend unless an invalidation happened since generation.
func (c *ttlCache[V]) fill(generation uint64, key string, value V, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if generation == c.generation {
		c.store(key, value, ttl)
	}
}

// put records a value the caller just wrote to the backend. It advances the
// generation too, so a lookup that read the old value cannot replace it.
func (c *ttlCache[V]) put(key string, value V, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	c.store(key, value, ttl)
}

// store records a value, pruning expired or arbitrary entries at the bound.
func (c *ttlCache[V]) store(key string, value V, ttl time.Duration) {
	if len(c.entries) >= maximumTagEntries {
		now := time.Now()
		for existing, entry := range c.entries {
			if now.After(entry.expires) || len(c.entries) >= maximumTagEntries {
				delete(c.entries, existing)
			}
		}
	}
	c.entries[key] = ttlEntry[V]{value: value, expires: time.Now().Add(ttl)}
}

// invalidate drops every cached value of a repository.
func (c *ttlCache[V]) invalidate(bucket, repository string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	prefix := bucket + "\x00" + repository + "\x00"
	for key := range c.entries {
		if strings.HasPrefix(key, prefix) {
			delete(c.entries, key)
		}
	}
}

// retain drops cached values of registries that are no longer configured.
func (c *ttlCache[V]) retain(buckets map[string]bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key := range c.entries {
		bucket, _, _ := strings.Cut(key, "\x00")
		if !buckets[bucket] {
			delete(c.entries, key)
		}
	}
}

// writeRegistryError writes one OCI Distribution JSON error response.
func writeRegistryError(response http.ResponseWriter, status int, code, message string) {
	for _, name := range []string{"Content-Length", "Docker-Content-Digest", "Accept-Ranges", "ETag", "Location"} {
		response.Header().Del(name)
	}
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("Cache-Control", "no-store")
	response.WriteHeader(status)
	var encoded bytes.Buffer
	_ = json.NewEncoder(&encoded).Encode(struct {
		Errors []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}{Errors: []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}{{Code: code, Message: message}}})
	_, _ = response.Write(encoded.Bytes())
}
