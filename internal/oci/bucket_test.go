// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package oci

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/podplane/adapters/storage"
	"github.com/podplane/adapters/storage/memory"
)

// testImage is a stored image manifest and its digest.
type testImage struct {
	body   []byte
	digest string
}

// newTestBucket returns a verified layout backend over an in-memory bucket.
func newTestBucket(t *testing.T) (*Bucket, storage.Bucket) {
	t.Helper()
	objects := &memory.Bucket{}
	backend := NewBucket(objects, nil)
	if err := backend.PutBlob(t.Context(), "apps/hello", DigestOf([]byte("x")), bytes.NewReader([]byte("x")), 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("PutBlob before Ready = %v; want ErrUnavailable", err)
	}
	if err := backend.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	return backend, objects
}

// putImage uploads a config and layer, then returns an image manifest that references them.
func putImage(t *testing.T, backend Backend, repository, content string) testImage {
	t.Helper()
	config, layer := []byte(`{"architecture":"amd64","os":"linux"}`), []byte(content)
	for _, blob := range [][]byte{config, layer} {
		if err := backend.PutBlob(t.Context(), repository, DigestOf(blob), bytes.NewReader(blob), int64(len(blob))); err != nil {
			t.Fatal(err)
		}
	}
	body := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":%q,"size":%d}]}`,
		MediaTypeOCIManifest, DigestOf(config), len(config), DigestOf(layer), len(layer))
	return testImage{body: body, digest: DigestOf(body)}
}

// recorder authorizes only the listed operations and records every decision.
type recorder struct {
	mu      sync.Mutex
	allowed []string
	seen    []string
}

// authorize implements Authorizer.
func (r *recorder) authorize(operation, previousDigest string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, operation+":"+previousDigest)
	if !slices.Contains(r.allowed, operation) {
		return ErrDenied
	}
	return nil
}

// publish puts image under tag.
func publish(ctx context.Context, backend Backend, tag string, image testImage, authorize Authorizer) error {
	_, err := backend.PutManifest(ctx, "apps/hello", tag, Descriptor{MediaType: MediaTypeOCIManifest, Digest: image.digest, Size: int64(len(image.body))}, image.body, authorize)
	return err
}

// TestBucketConcurrentPublicationsKeepEveryTag fails if index.json is
// rewritten without conditional writes, which drops racing tags.
func TestBucketConcurrentPublicationsKeepEveryTag(t *testing.T) {
	backend, _ := newTestBucket(t)
	image := putImage(t, backend, "apps/hello", "layer")
	allow := (&recorder{allowed: []string{OperationCreate}}).authorize
	var group sync.WaitGroup
	errs := make(chan error, 12)
	for index := range 12 {
		group.Go(func() { errs <- publish(t.Context(), backend, fmt.Sprintf("t%d", index), image, allow) })
	}
	group.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	tags, err := backend.Tags(t.Context(), "apps/hello")
	if err != nil || len(tags) != 12 {
		t.Fatalf("Tags() = %v, %v; want 12 tags", tags, err)
	}
	descriptor, _, err := backend.ResolveTag(t.Context(), "apps/hello", "t7")
	if err != nil || descriptor.Digest != image.digest || descriptor.MediaType != MediaTypeOCIManifest {
		t.Fatalf("ResolveTag() = %+v, %v", descriptor, err)
	}
}

// TestBucketTagOverwritePolicy distinguishes creating, re-pushing, and moving tags.
func TestBucketTagOverwritePolicy(t *testing.T) {
	backend, objects := newTestBucket(t)
	first := putImage(t, backend, "apps/hello", "first")
	second := putImage(t, backend, "apps/hello", "second")
	creator := &recorder{allowed: []string{OperationCreate}}
	if err := publish(t.Context(), backend, "v1", first, creator.authorize); err != nil {
		t.Fatal(err)
	}
	if got := creator.seen[len(creator.seen)-1]; got != OperationCreate+":" {
		t.Fatalf("new tag decision = %q; want create with no previous digest", got)
	}
	// Re-publishing the same digest changes nothing, so create suffices.
	if err := publish(t.Context(), backend, "v1", first, creator.authorize); err != nil {
		t.Fatalf("same-digest re-push = %v", err)
	}
	if got := creator.seen[len(creator.seen)-1]; got != OperationCreate+":"+first.digest {
		t.Fatalf("re-push decision = %q; want create from the first digest", got)
	}
	before, _, _ := storage.ReadAll(t.Context(), objects, "apps/hello/index.json")
	if err := publish(t.Context(), backend, "v1", second, creator.authorize); !errors.Is(err, ErrDenied) {
		t.Fatalf("moving a tag with only create = %v; want ErrDenied", err)
	}
	after, _, _ := storage.ReadAll(t.Context(), objects, "apps/hello/index.json")
	if !bytes.Equal(before, after) {
		t.Fatalf("denied update changed index.json:\n%s\n%s", before, after)
	}
	if got := creator.seen[len(creator.seen)-1]; got != OperationUpdate+":"+first.digest {
		t.Fatalf("last decision = %q; want update from the first digest", got)
	}
	updater := &recorder{allowed: []string{OperationCreate, OperationUpdate}}
	if err := publish(t.Context(), backend, "v1", second, updater.authorize); err != nil {
		t.Fatal(err)
	}
	if descriptor, _, err := backend.ResolveTag(t.Context(), "apps/hello", "v1"); err != nil || descriptor.Digest != second.digest {
		t.Fatalf("ResolveTag() = %+v, %v; want second image", descriptor, err)
	}
	// The replaced manifest stays addressable by digest, as Podplane Registry resolves digests through index.json.
	if _, body, err := backend.Manifest(t.Context(), "apps/hello", first.digest); err != nil || !bytes.Equal(body, first.body) {
		t.Fatalf("Manifest(first) = %v", err)
	}
	index, _, _, err := backend.readIndex(t.Context(), "apps/hello")
	if err != nil || len(index.Manifests) != 2 || !slices.ContainsFunc(index.Manifests, func(entry layoutDescriptor) bool { return entry.Digest == first.digest && entry.tag() == "" }) {
		t.Fatalf("index after update = %+v, %v", index, err)
	}
	if err := backend.DeleteManifest(t.Context(), "apps/hello", "v1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := backend.ResolveTag(t.Context(), "apps/hello", "v1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ResolveTag after untag = %v; want ErrNotFound", err)
	}
	if err := backend.DeleteManifest(t.Context(), "apps/hello", second.digest); err != nil {
		t.Fatalf("delete untagged digest = %v", err)
	}
	// The manifest blob outlives the delete, but like Podplane Registry the
	// backend serves only digests that index.json lists.
	if _, _, err := backend.Manifest(t.Context(), "apps/hello", second.digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Manifest after delete = %v; want ErrNotFound", err)
	}
	if err := backend.DeleteManifest(t.Context(), "apps/hello", second.digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete = %v; want ErrNotFound", err)
	}
}

// TestBucketServesOnlyPublishedManifests fails if a manifest-shaped blob
// uploaded through the blob API can be pulled as a manifest without being pushed.
func TestBucketServesOnlyPublishedManifests(t *testing.T) {
	backend, _ := newTestBucket(t)
	image := putImage(t, backend, "apps/hello", "layer")
	if err := backend.PutBlob(t.Context(), "apps/hello", image.digest, bytes.NewReader(image.body), int64(len(image.body))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := backend.Manifest(t.Context(), "apps/hello", image.digest); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Manifest of an unpublished blob = %v; want ErrNotFound", err)
	}
	if err := publish(t.Context(), backend, "", image, (&recorder{allowed: []string{OperationCreate}}).authorize); err != nil {
		t.Fatal(err)
	}
	if descriptor, body, err := backend.Manifest(t.Context(), "apps/hello", image.digest); err != nil || descriptor.MediaType != MediaTypeOCIManifest || !bytes.Equal(body, image.body) {
		t.Fatalf("Manifest after publishing = %+v, %v", descriptor, err)
	}
}

// TestBucketRejectsManifestsWithMissingContent prevents publishing dangling index entries.
func TestBucketRejectsManifestsWithMissingContent(t *testing.T) {
	backend, objects := newTestBucket(t)
	image := putImage(t, backend, "apps/hello", "layer")
	if err := backend.DeleteBlob(t.Context(), "apps/hello", DigestOf([]byte("layer"))); err != nil {
		t.Fatal(err)
	}
	err := publish(t.Context(), backend, "v1", image, (&recorder{allowed: []string{OperationCreate}}).authorize)
	if !errors.Is(err, ErrManifestBlobUnknown) {
		t.Fatalf("PutManifest() = %v; want ErrManifestBlobUnknown", err)
	}
	if _, err := objects.Head(t.Context(), "apps/hello/index.json"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("index.json exists after a rejected manifest: %v", err)
	}
}
