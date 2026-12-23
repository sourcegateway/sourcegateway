// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"regexp"
	"strings"
)

// Registry operations named by authorization rules.
const (
	OperationPull   = "registry.pull"
	OperationCreate = "registry.create"
	OperationUpdate = "registry.update"
	OperationDelete = "registry.delete"
)

// Media types and annotations shared with OCI image layouts.
const (
	MediaTypeOCIIndex      = "application/vnd.oci.image.index.v1+json"
	MediaTypeOCIManifest   = "application/vnd.oci.image.manifest.v1+json"
	MediaTypeDockerList    = "application/vnd.docker.distribution.manifest.list.v2+json"
	MediaTypeDockerImage   = "application/vnd.docker.distribution.manifest.v2+json"
	RefNameAnnotation      = "org.opencontainers.image.ref.name"
	MaxManifestSize        = 4 << 20
	maxIndexSize           = 16 << 20
	defaultManifestAccepts = MediaTypeOCIIndex + ", " + MediaTypeOCIManifest + ", " + MediaTypeDockerList + ", " + MediaTypeDockerImage
)

var (
	// ErrNotFound reports a missing repository, tag, manifest, or blob.
	ErrNotFound = errors.New("not found")
	// ErrDenied reports that authorization rejected the operation a write needed.
	ErrDenied = errors.New("denied")
	// ErrManifestInvalid reports a manifest that cannot be stored.
	ErrManifestInvalid = errors.New("manifest invalid")
	// ErrManifestBlobUnknown reports a manifest that references missing content.
	ErrManifestBlobUnknown = errors.New("manifest references unknown content")
	// ErrDigestInvalid reports content that does not match its digest.
	ErrDigestInvalid = errors.New("digest mismatch")
	// ErrUnsupported reports an operation the authoritative backend rejects as unsupported.
	ErrUnsupported = errors.New("unsupported")
	// ErrUnavailable reports that the backend cannot safely accept writes right now.
	ErrUnavailable = errors.New("backend unavailable")
	// ErrConflict reports that concurrent publications kept racing.
	ErrConflict = errors.New("concurrent update conflict")
)

var (
	digestPattern     = regexp.MustCompile(`^(sha256|sha512):([a-f0-9]+)$`)
	repositoryPattern = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
	tagPattern        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

// Descriptor identifies one manifest or blob. Referrers lists also carry
// each referrer's artifact type and annotations.
type Descriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

// Authorizer decides whether a manifest push may proceed. PutManifest calls it
// once it knows whether the push creates or updates its tag, with the digest
// the tag named before the push, or "" when the tag is new or absent.
type Authorizer func(operation, previousDigest string) error

// Backend is the authoritative store behind one ContainerRegistry. Repository
// names have already had the namespace and resource name removed.
type Backend interface {
	// Ready verifies the backend can serve, and for buckets that it enforces conditional writes.
	Ready(context.Context) error
	// ResolveTag returns the manifest a tag names, and its body when the lookup produced it.
	ResolveTag(ctx context.Context, repository, tag string) (Descriptor, []byte, error)
	// Manifest reads a manifest by digest.
	Manifest(ctx context.Context, repository, digest string) (Descriptor, []byte, error)
	// StatBlob returns a blob's size.
	StatBlob(ctx context.Context, repository, digest string) (int64, error)
	// Blob opens a blob for reading and returns its size.
	Blob(ctx context.Context, repository, digest string) (io.ReadCloser, int64, error)
	// Tags lists a repository's tags.
	Tags(ctx context.Context, repository string) ([]string, error)
	// PutBlob writes verified blob content of size bytes.
	PutBlob(ctx context.Context, repository, digest string, body io.Reader, size int64) error
	// MountBlob makes a blob from another repository available, reporting false when unsupported.
	MountBlob(ctx context.Context, repository, from, digest string) (bool, error)
	// PutManifest publishes a verified manifest, by tag when tag is set and
	// otherwise by digest. It returns the manifest's subject digest when the
	// backend indexed it for the referrers API, so the caller can send OCI-Subject.
	PutManifest(ctx context.Context, repository, tag string, manifest Descriptor, body []byte, authorize Authorizer) (string, error)
	// Referrers lists every manifest in repository whose subject is digest.
	// It returns ErrUnsupported when the backend has no referrers API, so that
	// clients fall back to the referrers tag schema.
	Referrers(ctx context.Context, repository, digest string) ([]Descriptor, error)
	// DeleteManifest removes a tag, or every reference to a manifest digest.
	DeleteManifest(ctx context.Context, repository, reference string) error
	// DeleteBlob removes a blob.
	DeleteBlob(ctx context.Context, repository, digest string) error
	// Close releases clients the backend owns.
	Close() error
}

// ValidRepository reports whether name is a valid OCI repository name.
func ValidRepository(name string) bool {
	return len(name) <= 255 && repositoryPattern.MatchString(name)
}

// ValidTag reports whether tag is a valid OCI tag.
func ValidTag(tag string) bool { return tagPattern.MatchString(tag) }

// ParseDigest validates a sha256 or sha512 digest and returns its parts.
func ParseDigest(digest string) (string, string, bool) {
	match := digestPattern.FindStringSubmatch(digest)
	if match == nil || match[1] == "sha256" && len(match[2]) != 64 || match[1] == "sha512" && len(match[2]) != 128 {
		return "", "", false
	}
	return match[1], match[2], true
}

// NewDigester returns a hash for digest's algorithm.
func NewDigester(digest string) (hash.Hash, bool) {
	algorithm, _, ok := ParseDigest(digest)
	if !ok {
		return nil, false
	}
	if algorithm == "sha512" {
		return sha512.New(), true
	}
	return sha256.New(), true
}

// DigestOf returns the sha256 digest of content.
func DigestOf(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Matches reports whether content has digest.
func Matches(digest string, content []byte) bool {
	digester, ok := NewDigester(digest)
	if !ok {
		return false
	}
	_, _ = digester.Write(content)
	_, encoded, _ := ParseDigest(digest)
	return hex.EncodeToString(digester.Sum(nil)) == encoded
}

// BlobKey returns the layout key of a blob or manifest in a repository.
func BlobKey(repository, digest string) string {
	algorithm, encoded, _ := ParseDigest(digest)
	return repository + "/blobs/" + algorithm + "/" + encoded
}

// IsManifestMediaType reports whether mediaType names a supported manifest format.
func IsManifestMediaType(mediaType string) bool {
	switch mediaType {
	case MediaTypeOCIIndex, MediaTypeOCIManifest, MediaTypeDockerList, MediaTypeDockerImage:
		return true
	default:
		return false
	}
}

// manifestDocument holds the fields used to validate a manifest and its references.
type manifestDocument struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Config        *Descriptor       `json:"config"`
	Layers        []Descriptor      `json:"layers"`
	Manifests     []Descriptor      `json:"manifests"`
	Subject       *Descriptor       `json:"subject"`
	ArtifactType  string            `json:"artifactType"`
	Annotations   map[string]string `json:"annotations"`
}

// References lists the blobs and child manifests a manifest requires.
type References struct {
	Blobs     []Descriptor
	Manifests []Descriptor
}

// ParseManifest validates a manifest body against its declared media type.
func ParseManifest(mediaType string, body []byte) (References, error) {
	if !IsManifestMediaType(mediaType) || len(body) == 0 || len(body) > MaxManifestSize {
		return References{}, ErrManifestInvalid
	}
	var document manifestDocument
	if err := json.Unmarshal(body, &document); err != nil || document.SchemaVersion != 2 || document.MediaType != "" && document.MediaType != mediaType {
		return References{}, ErrManifestInvalid
	}
	var references References
	valid := func(descriptor Descriptor) bool {
		_, _, ok := ParseDigest(descriptor.Digest)
		return ok && descriptor.Size >= 0
	}
	if document.Subject != nil && !valid(*document.Subject) {
		return References{}, ErrManifestInvalid
	}
	switch mediaType {
	case MediaTypeOCIIndex, MediaTypeDockerList:
		if document.Config != nil || len(document.Layers) != 0 {
			return References{}, ErrManifestInvalid
		}
		for _, child := range document.Manifests {
			if !valid(child) {
				return References{}, ErrManifestInvalid
			}
			references.Manifests = append(references.Manifests, child)
		}
	default:
		if document.Config == nil || !valid(*document.Config) || len(document.Manifests) != 0 {
			return References{}, ErrManifestInvalid
		}
		references.Blobs = append(references.Blobs, *document.Config)
		for _, layer := range document.Layers {
			if !valid(layer) {
				return References{}, ErrManifestInvalid
			}
			// Foreign layers are fetched from their own URLs, not this registry.
			if !strings.Contains(layer.MediaType, "foreign") && !strings.Contains(layer.MediaType, "nondistributable") {
				references.Blobs = append(references.Blobs, layer)
			}
		}
	}
	return references, nil
}

// DetectMediaType returns the mediaType a manifest body declares, if any.
func DetectMediaType(body []byte) string {
	var document struct {
		MediaType string `json:"mediaType"`
	}
	if json.Unmarshal(body, &document) != nil || !IsManifestMediaType(document.MediaType) {
		return ""
	}
	return document.MediaType
}

// Referrer reports the subject a manifest refers to, if any, and the
// descriptor that lists the manifest among the subject's referrers. Like the
// distribution spec, it takes the artifact type from the manifest's
// artifactType, falling back to an image manifest's config media type.
func Referrer(manifest Descriptor, body []byte) (string, Descriptor, bool) {
	var document manifestDocument
	if json.Unmarshal(body, &document) != nil || document.Subject == nil {
		return "", Descriptor{}, false
	}
	if _, _, ok := ParseDigest(document.Subject.Digest); !ok {
		return "", Descriptor{}, false
	}
	referrer := Descriptor{MediaType: manifest.MediaType, Digest: manifest.Digest, Size: manifest.Size, ArtifactType: document.artifactType(), Annotations: document.Annotations}
	return document.Subject.Digest, referrer, true
}

// Artifact returns a manifest's subject digest, or "" when it has no valid
// subject, and its artifact type by the same rule as Referrer.
func Artifact(body []byte) (subject, artifactType string) {
	var document manifestDocument
	if json.Unmarshal(body, &document) != nil {
		return "", ""
	}
	if document.Subject != nil {
		if _, _, ok := ParseDigest(document.Subject.Digest); ok {
			subject = document.Subject.Digest
		}
	}
	return subject, document.artifactType()
}

// artifactType returns the manifest's artifactType, falling back to an image
// manifest's config media type.
func (d manifestDocument) artifactType() string {
	if d.ArtifactType == "" && d.Config != nil {
		return d.Config.MediaType
	}
	return d.ArtifactType
}
