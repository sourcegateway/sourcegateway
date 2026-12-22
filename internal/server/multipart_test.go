// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sourcegateway/sourcegateway/api/v1alpha1"
	"github.com/sourcegateway/sourcegateway/internal/objectcache"
	"github.com/sourcegateway/sourcegateway/internal/objectstore"
	"github.com/sourcegateway/sourcegateway/internal/policy"
	"github.com/sourcegateway/sourcegateway/internal/routing"
)

// TestMultipartReaderStreamsAndSeeks checks assembly across file boundaries.
func TestMultipartReaderStreamsAndSeeks(t *testing.T) {
	root := t.TempDir()
	parts := make([]multipartPart, 0, 2)
	for index, contents := range []string{"abc", "defg"} {
		path := filepath.Join(root, string(rune('a'+index)))
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, multipartPart{path: path, size: int64(len(contents))})
	}
	reader := &multipartReader{parts: parts, total: 7}
	assembled, err := io.ReadAll(reader)
	if err != nil || string(assembled) != "abcdefg" {
		t.Fatalf("assembled = %q, %v", assembled, err)
	}
	if _, err := reader.Seek(2, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	remainder, err := io.ReadAll(reader)
	if err != nil || string(remainder) != "cdefg" {
		t.Fatalf("seek remainder = %q, %v", remainder, err)
	}
}

// TestMultipartStoreValidatesCompletion checks destination, order, and ETag binding.
func TestMultipartStoreValidatesCompletion(t *testing.T) {
	store := newMultipartStore()
	identifier, err := store.create("bucket", "key", "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	part := multipartPart{path: filepath.Join(t.TempDir(), "part"), size: 4, etag: "etag"}
	if err := store.storePart(identifier, "bucket", "key", 1, part); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.beginCompletion(identifier, "bucket", "other", []completedMultipartPart{{PartNumber: 1, ETag: `"etag"`}}); !errors.Is(err, errNoSuchUpload) {
		t.Fatalf("wrong destination returned %v", err)
	}
	if _, _, err := store.beginCompletion(identifier, "bucket", "key", []completedMultipartPart{{PartNumber: 1, ETag: `"wrong"`}}); !errors.Is(err, errInvalidPart) {
		t.Fatalf("wrong ETag returned %v", err)
	}
	parts, contentType, err := store.beginCompletion(identifier, "bucket", "key", []completedMultipartPart{{PartNumber: 1, ETag: `"etag"`}})
	if err != nil || len(parts) != 1 || contentType != "text/plain" {
		t.Fatalf("completion = %#v, %q, %v", parts, contentType, err)
	}
	upload, err := store.remove(identifier, "bucket", "key", true)
	if err != nil {
		t.Fatal(err)
	}
	cleanupMultipartUploads([]*multipartUpload{upload})
}

// putRecordingProvider records the body and options of each Put and answers with a fixed unquoted ETag.
type putRecordingProvider struct {
	objectstore.ObjectProvider
	body    []byte
	options objectstore.PutOptions
}

// Put stores the written body and options for inspection.
func (p *putRecordingProvider) Put(_ context.Context, key string, body io.Reader, size int64, options objectstore.PutOptions) (objectstore.ObjectInfo, error) {
	written, err := io.ReadAll(body)
	p.body, p.options = written, options
	return objectstore.ObjectInfo{Key: key, Size: size, ETag: "1712345678901234"}, err
}

// TestCompleteMultipartUploadQuotesETag checks that completion quotes the provider ETag like other responses and forwards preconditions.
func TestCompleteMultipartUploadQuotesETag(t *testing.T) {
	compiled, err := policy.CompileObject([]v1alpha1.ObjectAuthorizationRule{{Name: "write", Operations: []string{"object.write"}, Allow: "true"}})
	if err != nil {
		t.Fatal(err)
	}
	cache, err := objectcache.Open(t.TempDir(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	provider := &putRecordingProvider{}
	source := &routing.ObjectSource{Namespace: "agents", Name: "artifacts", Bucket: "bucket", Policy: compiled, Provider: provider}
	handler := &s3Handler{logger: slog.New(slog.DiscardHandler), cache: cache, multipart: newMultipartStore()}
	identifier, err := handler.multipart.create("bucket", "key", "text/plain")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "part")
	if err := os.WriteFile(path, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := handler.multipart.storePart(identifier, "bucket", "key", 1, multipartPart{path: path, size: 7, etag: "part-etag"}); err != nil {
		t.Fatal(err)
	}
	body := `<CompleteMultipartUpload><Part><ETag>"part-etag"</ETag><PartNumber>1</PartNumber></Part></CompleteMultipartUpload>`
	request := httptest.NewRequest(http.MethodPost, "/bucket/key?uploadId="+identifier, strings.NewReader(body))
	request.Header.Set("If-Match", `"1712345678901233"`)
	response := httptest.NewRecorder()
	handler.completeMultipartUpload(response, request, source, "key")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "<ETag>&#34;1712345678901234&#34;</ETag>") {
		t.Fatalf("response = %d %s", response.Code, response.Body.String())
	}
	if string(provider.body) != "payload" || provider.options.IfMatch != `"1712345678901233"` || provider.options.ContentType != "text/plain" {
		t.Fatalf("provider received %q with %#v", provider.body, provider.options)
	}
}
