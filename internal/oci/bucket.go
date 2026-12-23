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
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/podplane/adapters/storage"
)

const (
	// conditionalWriteProbe is the object CheckConditionalWrites creates and keeps.
	conditionalWriteProbe = ".sourcegateway/conditional-write-probe"
	// indexAttempts bounds optimistic retries when publications race.
	indexAttempts = 16
	// maxReferrerMemo bounds the remembered subjects of immutable manifests.
	maxReferrerMemo = 1 << 16
	layoutFile      = `{"imageLayoutVersion":"1.0.0"}`
)

// layoutIndex is an OCI image layout index.json. Unknown top-level fields
// written by other tools are preserved.
type layoutIndex struct {
	SchemaVersion int                        `json:"schemaVersion"`
	MediaType     string                     `json:"mediaType,omitempty"`
	Manifests     []layoutDescriptor         `json:"manifests"`
	Extra         map[string]json.RawMessage `json:"-"`
}

// layoutDescriptor is one index.json entry, with every OCI descriptor field so
// that rewriting the index keeps what other tools wrote. Tagged entries carry
// the ref-name annotation that Podplane Registry resolves tags with.
type layoutDescriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	URLs         []string          `json:"urls,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
	Data         []byte            `json:"data,omitempty"`
	Platform     json.RawMessage   `json:"platform,omitempty"`
	ArtifactType string            `json:"artifactType,omitempty"`
}

// tag returns the descriptor's ref-name annotation.
func (d layoutDescriptor) tag() string { return d.Annotations[RefNameAnnotation] }

// Bucket stores repositories as OCI image layouts under <repository>/.
type Bucket struct {
	bucket   storage.Bucket
	closer   io.Closer
	verified atomic.Bool
	// referrers remembers each manifest digest's subject. Manifests are
	// immutable, so entries never go stale; the map is reset at its bound.
	memoMu    sync.Mutex
	referrers map[string]referrerMemo
}

// referrerMemo is a manifest's subject digest, empty for none, and its referrer descriptor.
type referrerMemo struct {
	subject    string
	descriptor Descriptor
}

// NewBucket returns a layout backend for bucket; closer, when set, is closed with it.
func NewBucket(bucket storage.Bucket, closer io.Closer) *Bucket {
	return &Bucket{bucket: bucket, closer: closer, referrers: make(map[string]referrerMemo)}
}

// Ready verifies the bucket once enforces conditional writes, which keep
// concurrent index publication safe, then checks that it is reachable.
func (b *Bucket) Ready(ctx context.Context) error {
	if !b.verified.Load() {
		if err := storage.CheckConditionalWrites(ctx, b.bucket, conditionalWriteProbe); err != nil {
			return err
		}
		b.verified.Store(true)
	}
	_, err := b.bucket.List(ctx, storage.ListOptions{Limit: 1})
	return err
}

// writable rejects writes until conditional writes have been verified.
func (b *Bucket) writable() error {
	if !b.verified.Load() {
		return ErrUnavailable
	}
	return nil
}

// readIndex loads a repository index and its version; a missing index is empty.
func (b *Bucket) readIndex(ctx context.Context, repository string) (*layoutIndex, storage.Version, bool, error) {
	body, info, err := b.bucket.Get(ctx, repository+"/index.json", storage.GetOptions{})
	if errors.Is(err, storage.ErrNotFound) {
		return &layoutIndex{SchemaVersion: 2, MediaType: MediaTypeOCIIndex}, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	defer func() { _ = body.Close() }()
	if info.Size > maxIndexSize {
		return nil, "", false, errors.New("index.json is too large")
	}
	encoded, err := io.ReadAll(io.LimitReader(body, maxIndexSize+1))
	if err != nil {
		return nil, "", false, err
	}
	index, err := decodeIndex(encoded)
	if err != nil {
		return nil, "", false, err
	}
	return index, info.Version, true, nil
}

// decodeIndex parses index.json while keeping fields this package does not manage.
func decodeIndex(encoded []byte) (*layoutIndex, error) {
	var index layoutIndex
	if err := json.Unmarshal(encoded, &index); err != nil {
		return nil, fmt.Errorf("decode index.json: %w", err)
	}
	if err := json.Unmarshal(encoded, &index.Extra); err != nil {
		return nil, fmt.Errorf("decode index.json: %w", err)
	}
	for _, managed := range []string{"schemaVersion", "mediaType", "manifests"} {
		delete(index.Extra, managed)
	}
	return &index, nil
}

// encodeIndex serializes index.json with preserved unknown fields.
func encodeIndex(index *layoutIndex) ([]byte, error) {
	fields := make(map[string]any, len(index.Extra)+3)
	for name, value := range index.Extra {
		fields[name] = value
	}
	fields["schemaVersion"] = 2
	if index.MediaType != "" {
		fields["mediaType"] = index.MediaType
	}
	if index.Manifests == nil {
		index.Manifests = []layoutDescriptor{}
	}
	fields["manifests"] = index.Manifests
	return json.Marshal(fields)
}

// updateIndex applies change to a repository index with optimistic concurrency.
// change returns false when the index needs no write.
func (b *Bucket) updateIndex(ctx context.Context, repository string, change func(*layoutIndex) (bool, error)) error {
	for attempt := range indexAttempts {
		index, version, exists, err := b.readIndex(ctx, repository)
		if err != nil {
			return err
		}
		changed, err := change(index)
		if err != nil || !changed {
			return err
		}
		encoded, err := encodeIndex(index)
		if err != nil {
			return err
		}
		options := storage.PutOptions{ContentType: "application/json", IfMatch: version, IfNotExist: !exists}
		_, err = b.bucket.Put(ctx, repository+"/index.json", bytes.NewReader(encoded), int64(len(encoded)), options)
		if err == nil {
			return nil
		}
		if !errors.Is(err, storage.ErrPreconditionFailed) && !errors.Is(err, storage.ErrConflict) {
			return err
		}
		// Another publication won; back off briefly and apply the change to its result.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 10 * time.Millisecond):
		}
	}
	return ErrConflict
}

// ResolveTag finds a tag's descriptor in index.json.
func (b *Bucket) ResolveTag(ctx context.Context, repository, tag string) (Descriptor, []byte, error) {
	index, _, exists, err := b.readIndex(ctx, repository)
	if err != nil {
		return Descriptor{}, nil, err
	}
	if exists {
		for _, entry := range index.Manifests {
			if entry.tag() == tag {
				return Descriptor{MediaType: entry.MediaType, Digest: entry.Digest, Size: entry.Size}, nil, nil
			}
		}
	}
	return Descriptor{}, nil, ErrNotFound
}

// Manifest reads a manifest that index.json lists. Like Podplane Registry, it
// resolves digests through the index, so a deleted manifest or a blob that was
// never published as a manifest is not served.
func (b *Bucket) Manifest(ctx context.Context, repository, digest string) (Descriptor, []byte, error) {
	index, _, _, err := b.readIndex(ctx, repository)
	if err != nil {
		return Descriptor{}, nil, err
	}
	position := slices.IndexFunc(index.Manifests, func(entry layoutDescriptor) bool { return entry.Digest == digest })
	if position < 0 {
		return Descriptor{}, nil, ErrNotFound
	}
	mediaType := index.Manifests[position].MediaType
	body, info, err := b.bucket.Get(ctx, BlobKey(repository, digest), storage.GetOptions{})
	if err != nil {
		return Descriptor{}, nil, mapStorageError(err)
	}
	defer func() { _ = body.Close() }()
	if info.Size > MaxManifestSize {
		return Descriptor{}, nil, ErrManifestInvalid
	}
	content, err := io.ReadAll(io.LimitReader(body, MaxManifestSize+1))
	if err != nil {
		return Descriptor{}, nil, err
	}
	if !Matches(digest, content) {
		return Descriptor{}, nil, ErrDigestInvalid
	}
	if !IsManifestMediaType(mediaType) {
		mediaType = DetectMediaType(content)
	}
	if !IsManifestMediaType(mediaType) {
		return Descriptor{}, nil, ErrManifestInvalid
	}
	return Descriptor{MediaType: mediaType, Digest: digest, Size: int64(len(content))}, content, nil
}

// StatBlob returns a blob object's size.
func (b *Bucket) StatBlob(ctx context.Context, repository, digest string) (int64, error) {
	info, err := b.bucket.Head(ctx, BlobKey(repository, digest))
	if err != nil {
		return 0, mapStorageError(err)
	}
	return info.Size, nil
}

// Blob opens a blob object.
func (b *Bucket) Blob(ctx context.Context, repository, digest string) (io.ReadCloser, int64, error) {
	body, info, err := b.bucket.Get(ctx, BlobKey(repository, digest), storage.GetOptions{})
	if err != nil {
		return nil, 0, mapStorageError(err)
	}
	return body, info.Size, nil
}

// Tags lists the ref-name annotations in index.json.
func (b *Bucket) Tags(ctx context.Context, repository string) ([]string, error) {
	index, _, exists, err := b.readIndex(ctx, repository)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	tags := make([]string, 0, len(index.Manifests))
	for _, entry := range index.Manifests {
		if tag := entry.tag(); tag != "" && !slices.Contains(tags, tag) {
			tags = append(tags, tag)
		}
	}
	sort.Strings(tags)
	return tags, nil
}

// PutBlob writes an immutable blob object once; an existing blob is kept.
func (b *Bucket) PutBlob(ctx context.Context, repository, digest string, body io.Reader, size int64) error {
	if err := b.writable(); err != nil {
		return err
	}
	_, err := b.bucket.Put(ctx, BlobKey(repository, digest), body, size, storage.PutOptions{ContentType: "application/octet-stream", IfNotExist: true})
	if errors.Is(err, storage.ErrPreconditionFailed) || errors.Is(err, storage.ErrConflict) {
		// Content-addressed objects with the same key have the same content.
		if _, headErr := b.bucket.Head(ctx, BlobKey(repository, digest)); headErr == nil {
			return nil
		}
	}
	return err
}

// MountBlob copies a blob between repositories in the same bucket.
func (b *Bucket) MountBlob(ctx context.Context, repository, from, digest string) (bool, error) {
	if err := b.writable(); err != nil {
		return false, err
	}
	if _, err := b.bucket.Head(ctx, BlobKey(repository, digest)); err == nil {
		return true, nil
	}
	_, err := storage.Copy(ctx, b.bucket, BlobKey(repository, digest), BlobKey(from, digest), storage.CopyOptions{IfNotExist: true})
	switch {
	case err == nil, errors.Is(err, storage.ErrPreconditionFailed), errors.Is(err, storage.ErrConflict):
		return true, nil
	case errors.Is(err, storage.ErrNotFound):
		return false, nil
	default:
		return false, err
	}
}

// PutManifest stores a manifest blob, then publishes it in index.json. Blobs
// are always written before the index so readers never see dangling entries.
func (b *Bucket) PutManifest(ctx context.Context, repository, tag string, manifest Descriptor, body []byte, authorize Authorizer) (string, error) {
	if err := b.writable(); err != nil {
		return "", err
	}
	references, err := ParseManifest(manifest.MediaType, body)
	if err != nil {
		return "", err
	}
	// Authorize against the current state before checking or writing content,
	// so an unauthorized caller cannot probe which blobs exist. Tagged
	// publications are authorized again against the state they replace.
	operation, previous := OperationCreate, ""
	if tag != "" {
		index, _, _, err := b.readIndex(ctx, repository)
		if err != nil {
			return "", err
		}
		operation, previous, _ = tagOperation(index, tag, manifest.Digest)
	}
	if err := authorize(operation, previous); err != nil {
		return "", err
	}
	for _, blob := range references.Blobs {
		if _, err := b.StatBlob(ctx, repository, blob.Digest); err != nil {
			if errors.Is(err, ErrNotFound) {
				return "", ErrManifestBlobUnknown
			}
			return "", err
		}
	}
	for _, child := range references.Manifests {
		if _, err := b.StatBlob(ctx, repository, child.Digest); err != nil {
			if errors.Is(err, ErrNotFound) {
				return "", ErrManifestBlobUnknown
			}
			return "", err
		}
	}
	if err := b.PutBlob(ctx, repository, manifest.Digest, bytes.NewReader(body), int64(len(body))); err != nil {
		return "", err
	}
	if _, err := b.bucket.Put(ctx, repository+"/oci-layout", bytes.NewReader([]byte(layoutFile)), int64(len(layoutFile)), storage.PutOptions{ContentType: "application/json", IfNotExist: true}); err != nil &&
		!errors.Is(err, storage.ErrPreconditionFailed) && !errors.Is(err, storage.ErrConflict) {
		return "", err
	}
	entry := layoutDescriptor{MediaType: manifest.MediaType, Digest: manifest.Digest, Size: manifest.Size}
	err = b.updateIndex(ctx, repository, func(index *layoutIndex) (bool, error) {
		if tag == "" {
			for _, existing := range index.Manifests {
				if existing.Digest == manifest.Digest {
					return false, nil
				}
			}
			index.Manifests = append(index.Manifests, entry)
			return true, nil
		}
		// Authorize against the state this attempt will replace, so a racing
		// publication cannot turn an allowed create into an unauthorized update.
		operation, previous, position := tagOperation(index, tag, manifest.Digest)
		if err := authorize(operation, previous); err != nil {
			return false, err
		}
		if position >= 0 && operation == OperationCreate {
			return false, nil
		}
		tagged := entry
		tagged.Annotations = map[string]string{RefNameAnnotation: tag}
		if position >= 0 {
			previous := index.Manifests[position]
			index.Manifests = slices.Delete(index.Manifests, position, position+1)
			// Keep the previous manifest addressable by digest when nothing else references it.
			if !slices.ContainsFunc(index.Manifests, func(other layoutDescriptor) bool { return other.Digest == previous.Digest }) {
				delete(previous.Annotations, RefNameAnnotation)
				if len(previous.Annotations) == 0 {
					previous.Annotations = nil
				}
				index.Manifests = append(index.Manifests, previous)
			}
		}
		// A tagged entry replaces an untagged entry for the same digest.
		index.Manifests = slices.DeleteFunc(index.Manifests, func(other layoutDescriptor) bool {
			return other.Digest == manifest.Digest && other.tag() == ""
		})
		index.Manifests = append(index.Manifests, tagged)
		return true, nil
	})
	if err != nil {
		return "", err
	}
	subject, _, _ := Referrer(manifest, body)
	return subject, nil
}

// tagOperation reports whether publishing digest as tag creates or updates
// it, the digest the tag currently names, and the position of that entry, or -1.
func tagOperation(index *layoutIndex, tag, digest string) (string, string, int) {
	for i, existing := range index.Manifests {
		if existing.tag() == tag {
			if existing.Digest != digest {
				return OperationUpdate, existing.Digest, i
			}
			return OperationCreate, existing.Digest, i
		}
	}
	return OperationCreate, "", -1
}

// Referrers scans the repository's index.json for manifests whose subject is
// digest. Every published manifest has an index.json entry, so the layout
// stays the source of truth and other OCI layout tools find the same referrers.
func (b *Bucket) Referrers(ctx context.Context, repository, digest string) ([]Descriptor, error) {
	index, _, exists, err := b.readIndex(ctx, repository)
	if err != nil || !exists {
		return nil, err
	}
	referrers := []Descriptor{}
	seen := make(map[string]bool, len(index.Manifests))
	for _, entry := range index.Manifests {
		if seen[entry.Digest] {
			continue
		}
		seen[entry.Digest] = true
		memo, err := b.referrer(ctx, repository, entry)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if memo.subject == digest {
			referrers = append(referrers, memo.descriptor)
		}
	}
	return referrers, nil
}

// referrer reads, or recalls, the subject of the manifest an index entry names.
func (b *Bucket) referrer(ctx context.Context, repository string, entry layoutDescriptor) (referrerMemo, error) {
	b.memoMu.Lock()
	memo, found := b.referrers[entry.Digest]
	b.memoMu.Unlock()
	if found {
		return memo, nil
	}
	descriptor, content, err := b.Manifest(ctx, repository, entry.Digest)
	if err != nil {
		return referrerMemo{}, err
	}
	if entry.MediaType != "" {
		descriptor.MediaType = entry.MediaType
	}
	memo.subject, memo.descriptor, _ = Referrer(descriptor, content)
	b.memoMu.Lock()
	if len(b.referrers) >= maxReferrerMemo {
		clear(b.referrers)
	}
	b.referrers[entry.Digest] = memo
	b.memoMu.Unlock()
	return memo, nil
}

// DeleteManifest untags a tag, or removes every index entry for a digest.
func (b *Bucket) DeleteManifest(ctx context.Context, repository, reference string) error {
	if err := b.writable(); err != nil {
		return err
	}
	_, _, isDigest := ParseDigest(reference)
	found := false
	err := b.updateIndex(ctx, repository, func(index *layoutIndex) (bool, error) {
		found = false
		kept := index.Manifests[:0:0]
		var untagged *layoutDescriptor
		for _, entry := range index.Manifests {
			switch {
			case isDigest && entry.Digest == reference:
				found = true
			case !isDigest && entry.tag() == reference:
				found = true
				previous := entry
				untagged = &previous
			default:
				kept = append(kept, entry)
			}
		}
		if untagged != nil && !slices.ContainsFunc(kept, func(other layoutDescriptor) bool { return other.Digest == untagged.Digest }) {
			delete(untagged.Annotations, RefNameAnnotation)
			if len(untagged.Annotations) == 0 {
				untagged.Annotations = nil
			}
			kept = append(kept, *untagged)
		}
		index.Manifests = kept
		return found, nil
	})
	if err == nil && !found {
		return ErrNotFound
	}
	return err
}

// DeleteBlob removes a blob object.
func (b *Bucket) DeleteBlob(ctx context.Context, repository, digest string) error {
	if err := b.writable(); err != nil {
		return err
	}
	if _, err := b.bucket.Head(ctx, BlobKey(repository, digest)); err != nil {
		return mapStorageError(err)
	}
	return b.bucket.Delete(ctx, BlobKey(repository, digest), storage.DeleteOptions{})
}

// Close releases the bucket client when this backend owns it.
func (b *Bucket) Close() error {
	if b.closer == nil {
		return nil
	}
	return b.closer.Close()
}

// mapStorageError converts missing objects to ErrNotFound.
func mapStorageError(err error) error {
	if errors.Is(err, storage.ErrNotFound) {
		return ErrNotFound
	}
	return err
}
