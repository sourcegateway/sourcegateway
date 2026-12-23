// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// maxListPages bounds how many upstream tag-list or referrers pages one request follows.
	maxListPages = 100
	// maxTokenResponse bounds token service responses.
	maxTokenResponse = 1 << 20
)

// UpstreamConfig configures an OCI Distribution registry backend.
type UpstreamConfig struct {
	// Origin is the registry's normalized origin, such as https://ghcr.io.
	Origin string
	// Username and Password are optional Basic credentials for the registry.
	Username string
	Password string
	// TokenOrigin is an additional origin that may receive the credentials as a token service.
	TokenOrigin string
	// InsecureOrigins lists plaintext HTTP origins allowed for development.
	InsecureOrigins []string
	// Transport overrides the HTTP transport, for tests.
	Transport http.RoundTripper
}

// upstreamToken is one cached bearer token for a repository scope.
type upstreamToken struct {
	value   string
	expires time.Time
}

// Upstream forwards to an OCI Distribution registry, which stays authoritative.
type Upstream struct {
	config UpstreamConfig
	client *http.Client
	mu     sync.Mutex
	tokens map[string]upstreamToken
	basic  bool
}

// NewUpstream returns a backend for an upstream registry.
func NewUpstream(config UpstreamConfig) *Upstream {
	transport := config.Transport
	if transport == nil {
		// Close drops idle connections, so each backend owns its transport
		// rather than closing those of every other user of the default one.
		transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	backend := &Upstream{config: config, tokens: make(map[string]upstreamToken)}
	backend.client = &http.Client{Transport: transport, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		// Blob downloads commonly redirect to storage; Go drops Authorization on cross-host redirects.
		if len(via) >= 3 {
			return errors.New("too many redirects")
		}
		if !backend.permitted(request.URL) {
			return errors.New("redirect to an untrusted origin rejected")
		}
		return nil
	}}
	return backend
}

// permitted reports whether target may be contacted: HTTPS or an allowed plaintext origin.
func (b *Upstream) permitted(target *url.URL) bool {
	return target.Scheme == "https" || target.Scheme == "http" && slices.Contains(b.config.InsecureOrigins, origin(target))
}

// origin returns a URL's scheme and host.
func origin(target *url.URL) string {
	return strings.ToLower(target.Scheme) + "://" + strings.ToLower(target.Host)
}

// requestSpec describes one upstream call.
type requestSpec struct {
	method     string
	repository string
	path       string
	target     string
	push       bool
	header     http.Header
	body       func() (io.Reader, error)
	length     int64
}

// do sends a request, answering Bearer or Basic challenges once.
func (b *Upstream) do(ctx context.Context, spec requestSpec) (*http.Response, error) {
	scope := ""
	if spec.repository != "" {
		scope = "repository:" + spec.repository + ":pull"
		if spec.push {
			scope += ",push"
		}
	}
	target := spec.target
	if target == "" {
		target = b.config.Origin + "/v2/" + spec.repository + spec.path
		if spec.repository == "" {
			target = b.config.Origin + "/v2/"
		}
	}
	for attempt := 0; ; attempt++ {
		request, err := http.NewRequestWithContext(ctx, spec.method, target, nil)
		if err != nil {
			return nil, err
		}
		for name, values := range spec.header {
			request.Header[name] = values
		}
		if spec.body != nil {
			body, err := spec.body()
			if err != nil {
				return nil, err
			}
			request.Body = io.NopCloser(body)
			request.ContentLength = spec.length
		}
		b.authorize(request, scope)
		response, err := b.client.Do(request)
		if err != nil {
			return nil, err
		}
		if response.StatusCode != http.StatusUnauthorized || attempt > 0 {
			return response, nil
		}
		challenge := response.Header.Get("WWW-Authenticate")
		drain(response)
		if err := b.answer(ctx, challenge, scope); err != nil {
			return nil, err
		}
	}
}

// authorize attaches a cached token or Basic credentials.
func (b *Upstream) authorize(request *http.Request, scope string) {
	if origin(request.URL) != b.config.Origin {
		return
	}
	b.mu.Lock()
	token, found := b.tokens[scope]
	basic := b.basic
	b.mu.Unlock()
	switch {
	case found && time.Now().Before(token.expires):
		request.Header.Set("Authorization", "Bearer "+token.value)
	case basic && b.config.Username != "":
		request.SetBasicAuth(b.config.Username, b.config.Password)
	}
}

// answer obtains credentials for a WWW-Authenticate challenge.
func (b *Upstream) answer(ctx context.Context, challenge, scope string) error {
	scheme, parameters := parseChallenge(challenge)
	switch scheme {
	case "basic":
		if b.config.Username == "" {
			return fmt.Errorf("%w: upstream requires credentials", ErrDenied)
		}
		b.mu.Lock()
		b.basic = true
		b.mu.Unlock()
		return nil
	case "bearer":
		return b.fetchToken(ctx, parameters, scope)
	default:
		return fmt.Errorf("%w: unsupported upstream authentication challenge", ErrDenied)
	}
}

// fetchToken exchanges credentials, or nothing for anonymous access, for a scoped token.
func (b *Upstream) fetchToken(ctx context.Context, parameters map[string]string, scope string) error {
	realm, err := url.Parse(parameters["realm"])
	if err != nil || realm.Host == "" || !b.permitted(realm) {
		return errors.New("upstream token realm is not trusted")
	}
	query := realm.Query()
	if service := parameters["service"]; service != "" {
		query.Set("service", service)
	}
	if scope != "" {
		query.Set("scope", scope)
	}
	realm.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, realm.String(), nil)
	if err != nil {
		return err
	}
	// Send credentials only to the registry itself or its configured token service.
	if realmOrigin := origin(realm); b.config.Username != "" && (realmOrigin == b.config.Origin || realmOrigin == b.config.TokenOrigin) {
		request.SetBasicAuth(b.config.Username, b.config.Password)
	}
	response, err := b.client.Do(request)
	if err != nil {
		return err
	}
	defer drain(response)
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: upstream token service returned %d", ErrDenied, response.StatusCode)
	}
	var token struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxTokenResponse)).Decode(&token); err != nil {
		return errors.New("upstream token response is invalid")
	}
	value := token.Token
	if value == "" {
		value = token.AccessToken
	}
	if value == "" {
		return errors.New("upstream token response is empty")
	}
	lifetime := time.Duration(token.ExpiresIn) * time.Second
	if lifetime < time.Minute {
		lifetime = time.Minute
	}
	b.mu.Lock()
	b.tokens[scope] = upstreamToken{value: value, expires: time.Now().Add(lifetime - 10*time.Second)}
	if len(b.tokens) > 1024 {
		for key, cached := range b.tokens {
			if time.Now().After(cached.expires) {
				delete(b.tokens, key)
			}
		}
	}
	b.mu.Unlock()
	return nil
}

// parseChallenge parses a WWW-Authenticate header into its scheme and parameters.
func parseChallenge(header string) (string, map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(header), " ")
	parameters := make(map[string]string)
	for rest != "" {
		rest = strings.TrimLeft(rest, " ,")
		name, value, found := strings.Cut(rest, "=")
		if !found {
			break
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if strings.HasPrefix(value, `"`) {
			end := strings.Index(value[1:], `"`)
			if end < 0 {
				break
			}
			parameters[name] = value[1 : end+1]
			rest = value[end+2:]
		} else {
			value, rest, _ = strings.Cut(value, ",")
			parameters[name] = strings.TrimSpace(value)
		}
	}
	return strings.ToLower(scheme), parameters
}

// drain discards and closes a response body so its connection can be reused.
func drain(response *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	_ = response.Body.Close()
}

// statusError maps an unexpected upstream response to a package error.
func statusError(response *http.Response) error {
	defer drain(response)
	var envelope struct {
		Errors []struct {
			Code string `json:"code"`
		} `json:"errors"`
	}
	_ = json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(&envelope)
	for _, item := range envelope.Errors {
		switch item.Code {
		case "MANIFEST_BLOB_UNKNOWN", "BLOB_UNKNOWN":
			if response.StatusCode == http.StatusBadRequest {
				return ErrManifestBlobUnknown
			}
		case "MANIFEST_INVALID", "TAG_INVALID":
			return ErrManifestInvalid
		case "DIGEST_INVALID":
			return ErrDigestInvalid
		}
	}
	switch response.StatusCode {
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w: upstream rejected the request", ErrDenied)
	case http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return ErrUnsupported
	default:
		return fmt.Errorf("upstream returned status %d", response.StatusCode)
	}
}

// Ready checks that the upstream answers the OCI version check.
func (b *Upstream) Ready(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, b.config.Origin+"/v2/", nil)
	if err != nil {
		return err
	}
	response, err := b.client.Do(request)
	if err != nil {
		return err
	}
	defer drain(response)
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusUnauthorized {
		return fmt.Errorf("upstream version check returned %d", response.StatusCode)
	}
	return nil
}

// manifestHeader requests every supported manifest format.
func manifestHeader() http.Header {
	return http.Header{"Accept": {defaultManifestAccepts}}
}

// fetchManifest downloads a manifest by tag or digest and verifies its digest.
func (b *Upstream) fetchManifest(ctx context.Context, repository, reference string) (Descriptor, []byte, error) {
	response, err := b.do(ctx, requestSpec{method: http.MethodGet, repository: repository, path: "/manifests/" + reference, header: manifestHeader()})
	if err != nil {
		return Descriptor{}, nil, err
	}
	if response.StatusCode != http.StatusOK {
		return Descriptor{}, nil, statusError(response)
	}
	defer drain(response)
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxManifestSize+1))
	if err != nil {
		return Descriptor{}, nil, err
	}
	if len(body) > MaxManifestSize {
		return Descriptor{}, nil, ErrManifestInvalid
	}
	mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if !IsManifestMediaType(mediaType) {
		mediaType = DetectMediaType(body)
	}
	if !IsManifestMediaType(mediaType) {
		return Descriptor{}, nil, ErrManifestInvalid
	}
	digest := DigestOf(body)
	if _, _, isDigest := ParseDigest(reference); isDigest {
		if !Matches(reference, body) {
			return Descriptor{}, nil, ErrDigestInvalid
		}
		digest = reference
	} else if header := response.Header.Get("Docker-Content-Digest"); header != "" && !Matches(header, body) {
		return Descriptor{}, nil, ErrDigestInvalid
	}
	return Descriptor{MediaType: mediaType, Digest: digest, Size: int64(len(body))}, body, nil
}

// ResolveTag downloads the manifest a tag names.
func (b *Upstream) ResolveTag(ctx context.Context, repository, tag string) (Descriptor, []byte, error) {
	return b.fetchManifest(ctx, repository, tag)
}

// Manifest downloads a manifest by digest.
func (b *Upstream) Manifest(ctx context.Context, repository, digest string) (Descriptor, []byte, error) {
	return b.fetchManifest(ctx, repository, digest)
}

// StatBlob asks the upstream for a blob's size.
func (b *Upstream) StatBlob(ctx context.Context, repository, digest string) (int64, error) {
	response, err := b.do(ctx, requestSpec{method: http.MethodHead, repository: repository, path: "/blobs/" + digest})
	if err != nil {
		return 0, err
	}
	if response.StatusCode != http.StatusOK {
		return 0, statusError(response)
	}
	drain(response)
	return response.ContentLength, nil
}

// Blob opens an upstream blob.
func (b *Upstream) Blob(ctx context.Context, repository, digest string) (io.ReadCloser, int64, error) {
	response, err := b.do(ctx, requestSpec{method: http.MethodGet, repository: repository, path: "/blobs/" + digest})
	if err != nil {
		return nil, 0, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, 0, statusError(response)
	}
	return response.Body, response.ContentLength, nil
}

// Tags collects every page of the upstream tag list.
func (b *Upstream) Tags(ctx context.Context, repository string) ([]string, error) {
	var tags []string
	target := b.config.Origin + "/v2/" + repository + "/tags/list?n=1000"
	for range maxListPages {
		response, err := b.do(ctx, requestSpec{method: http.MethodGet, repository: repository, target: target})
		if err != nil {
			return nil, err
		}
		if response.StatusCode != http.StatusOK {
			return nil, statusError(response)
		}
		var page struct {
			Tags []string `json:"tags"`
		}
		err = json.NewDecoder(io.LimitReader(response.Body, 16<<20)).Decode(&page)
		link := response.Header.Get("Link")
		drain(response)
		if err != nil {
			return nil, fmt.Errorf("upstream tag list is invalid: %w", err)
		}
		tags = append(tags, page.Tags...)
		next, err := b.nextPage(link, target)
		if err != nil {
			return nil, err
		}
		if next == "" {
			sort.Strings(tags)
			return slices.Compact(tags), nil
		}
		target = next
	}
	return nil, errors.New("upstream tag list has too many pages")
}

// nextPage returns the next page of a paginated list, or "" on the last page.
// A next link outside the upstream's /v2/ API is an error rather than the end
// of the list, so a list is never silently cut short.
func (b *Upstream) nextPage(link, base string) (string, error) {
	next := nextLink(link, base)
	if next != "" && !strings.HasPrefix(next, b.config.Origin+"/v2/") {
		return "", errors.New("upstream pagination link leaves its registry API")
	}
	return next, nil
}

// nextLink resolves an RFC 8288 rel="next" Link header against base.
func nextLink(header, base string) string {
	for _, part := range strings.Split(header, ",") {
		reference, parameters, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.Contains(strings.ReplaceAll(parameters, " ", ""), `rel="next"`) {
			continue
		}
		reference = strings.Trim(strings.TrimSpace(reference), "<>")
		baseURL, err := url.Parse(base)
		if err != nil {
			return ""
		}
		resolved, err := baseURL.Parse(reference)
		if err != nil {
			return ""
		}
		return resolved.String()
	}
	return ""
}

// PutBlob uploads a blob with the standard POST then PUT flow, skipping existing blobs.
func (b *Upstream) PutBlob(ctx context.Context, repository, digest string, body io.Reader, size int64) error {
	if _, err := b.StatBlob(ctx, repository, digest); err == nil {
		return nil
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	response, err := b.do(ctx, requestSpec{method: http.MethodPost, repository: repository, path: "/blobs/uploads/", push: true,
		body: func() (io.Reader, error) { return http.NoBody, nil }})
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusAccepted {
		return statusError(response)
	}
	location, err := uploadLocation(response)
	drain(response)
	if err != nil {
		return err
	}
	query := location.Query()
	query.Set("digest", digest)
	location.RawQuery = query.Encode()
	if !b.permitted(location) {
		return errors.New("upstream upload location is not trusted")
	}
	response, err = b.do(ctx, requestSpec{method: http.MethodPut, repository: repository, target: location.String(), push: true, length: size,
		header: http.Header{"Content-Type": {"application/octet-stream"}},
		body:   replayable(body),
	})
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusCreated {
		return statusError(response)
	}
	drain(response)
	return nil
}

// replayable returns a body factory that rewinds seekable readers for retries.
func replayable(body io.Reader) func() (io.Reader, error) {
	first := true
	return func() (io.Reader, error) {
		if first {
			first = false
			return body, nil
		}
		seeker, ok := body.(io.Seeker)
		if !ok {
			return nil, errors.New("upload body cannot be replayed")
		}
		if _, err := seeker.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		return body, nil
	}
}

// uploadLocation resolves an upload session's Location header.
func uploadLocation(response *http.Response) (*url.URL, error) {
	value := response.Header.Get("Location")
	if value == "" {
		return nil, errors.New("upstream upload has no location")
	}
	return response.Request.URL.Parse(value)
}

// MountBlob asks the upstream to link a blob from another repository.
func (b *Upstream) MountBlob(ctx context.Context, repository, from, digest string) (bool, error) {
	path := "/blobs/uploads/?mount=" + url.QueryEscape(digest) + "&from=" + url.QueryEscape(from)
	response, err := b.do(ctx, requestSpec{method: http.MethodPost, repository: repository, path: path, push: true,
		body: func() (io.Reader, error) { return http.NoBody, nil }})
	if err != nil {
		return false, err
	}
	switch response.StatusCode {
	case http.StatusCreated:
		drain(response)
		return true, nil
	case http.StatusAccepted:
		// The upstream opened an upload instead; abandon it so the client uploads through us.
		if location, err := uploadLocation(response); err == nil && b.permitted(location) {
			cancel, cancelErr := b.do(ctx, requestSpec{method: http.MethodDelete, repository: repository, target: location.String(), push: true})
			if cancelErr == nil {
				drain(cancel)
			}
		}
		drain(response)
		return false, nil
	default:
		return false, statusError(response)
	}
}

// PutManifest authorizes against the upstream's current tag, then publishes the manifest.
// Distribution has no conditional writes: callers serialize tag writes to one
// repository, and a writer that bypasses them can still slip between the two.
func (b *Upstream) PutManifest(ctx context.Context, repository, tag string, manifest Descriptor, body []byte, authorize Authorizer) (string, error) {
	if _, err := ParseManifest(manifest.MediaType, body); err != nil {
		return "", err
	}
	operation, previous := OperationCreate, ""
	reference := manifest.Digest
	if tag != "" {
		reference = tag
		current, err := b.currentDigest(ctx, repository, tag)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return "", err
		}
		if err == nil {
			previous = current
			if current != manifest.Digest {
				operation = OperationUpdate
			}
		}
	}
	if err := authorize(operation, previous); err != nil {
		return "", err
	}
	response, err := b.do(ctx, requestSpec{method: http.MethodPut, repository: repository, path: "/manifests/" + reference, push: true,
		header: http.Header{"Content-Type": {manifest.MediaType}}, length: int64(len(body)),
		body: func() (io.Reader, error) { return bytes.NewReader(body), nil }})
	if err != nil {
		return "", err
	}
	if response.StatusCode != http.StatusCreated && response.StatusCode != http.StatusOK {
		return "", statusError(response)
	}
	if header := response.Header.Get("Docker-Content-Digest"); header != "" && header != manifest.Digest {
		drain(response)
		return "", ErrDigestInvalid
	}
	drain(response)
	// Pass on the upstream's own OCI-Subject: without it, clients maintain the
	// referrers tag schema themselves, which an upstream without the API needs.
	subject := response.Header.Get("OCI-Subject")
	if _, _, ok := ParseDigest(subject); !ok {
		subject = ""
	}
	return subject, nil
}

// currentDigest returns the digest an upstream tag names.
func (b *Upstream) currentDigest(ctx context.Context, repository, tag string) (string, error) {
	response, err := b.do(ctx, requestSpec{method: http.MethodHead, repository: repository, path: "/manifests/" + tag, push: true, header: manifestHeader()})
	if err != nil {
		return "", err
	}
	if response.StatusCode != http.StatusOK {
		return "", statusError(response)
	}
	drain(response)
	if digest := response.Header.Get("Docker-Content-Digest"); digest != "" {
		if _, _, ok := ParseDigest(digest); ok {
			return digest, nil
		}
	}
	descriptor, _, err := b.fetchManifest(ctx, repository, tag)
	return descriptor.Digest, err
}

// Referrers collects every page of the upstream's referrers list. An upstream
// without the referrers API answers 404 or a non-index body; that is reported
// as ErrUnsupported, so clients use the referrers tag schema through the gateway.
func (b *Upstream) Referrers(ctx context.Context, repository, digest string) ([]Descriptor, error) {
	referrers := []Descriptor{}
	target := b.config.Origin + "/v2/" + repository + "/referrers/" + digest
	for range maxListPages {
		response, err := b.do(ctx, requestSpec{method: http.MethodGet, repository: repository, target: target, header: http.Header{"Accept": {MediaTypeOCIIndex}}})
		if err != nil {
			return nil, err
		}
		switch response.StatusCode {
		case http.StatusOK:
		case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
			drain(response)
			return nil, ErrUnsupported
		default:
			return nil, statusError(response)
		}
		if mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type")); mediaType != MediaTypeOCIIndex {
			drain(response)
			return nil, ErrUnsupported
		}
		var page struct {
			Manifests []Descriptor `json:"manifests"`
		}
		err = json.NewDecoder(io.LimitReader(response.Body, MaxManifestSize)).Decode(&page)
		link := response.Header.Get("Link")
		drain(response)
		if err != nil {
			return nil, fmt.Errorf("upstream referrers list is invalid: %w", err)
		}
		for _, referrer := range page.Manifests {
			// Skip entries this gateway cannot serve, such as the withdrawn OCI
			// artifact manifest type, rather than failing the whole list.
			if _, _, ok := ParseDigest(referrer.Digest); ok && referrer.Size >= 0 && IsManifestMediaType(referrer.MediaType) {
				referrers = append(referrers, referrer)
			}
		}
		next, err := b.nextPage(link, target)
		if err != nil {
			return nil, err
		}
		if next == "" {
			return referrers, nil
		}
		target = next
	}
	return nil, errors.New("upstream referrers list has too many pages")
}

// DeleteManifest deletes an upstream tag or manifest.
func (b *Upstream) DeleteManifest(ctx context.Context, repository, reference string) error {
	return b.remove(ctx, repository, "/manifests/"+reference)
}

// DeleteBlob deletes an upstream blob.
func (b *Upstream) DeleteBlob(ctx context.Context, repository, digest string) error {
	return b.remove(ctx, repository, "/blobs/"+digest)
}

// remove issues a DELETE and accepts any success status.
func (b *Upstream) remove(ctx context.Context, repository, path string) error {
	response, err := b.do(ctx, requestSpec{method: http.MethodDelete, repository: repository, path: path, push: true})
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return statusError(response)
	}
	drain(response)
	return nil
}

// Close releases idle upstream connections.
func (b *Upstream) Close() error {
	b.client.CloseIdleConnections()
	return nil
}
