// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package objectstore

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"cloud.google.com/go/storage"
	"google.golang.org/api/option"
)

// fakeGCS is an httptest GCS JSON API that lists names in pages of at most pageLimit and records upload queries.
type fakeGCS struct {
	names     []string
	pageLimit int
	mu        sync.Mutex
	uploads   []url.Values
}

// ServeHTTP answers object listings and uploads for the "bucket" bucket; uploads must carry the body "abc".
func (f *fakeGCS) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Content-Type", "application/json")
	query := request.URL.Query()
	switch {
	case request.Method == http.MethodGet && strings.HasSuffix(request.URL.Path, "/b/bucket/o"):
		start, _ := strconv.Atoi(query.Get("pageToken"))
		limit, _ := strconv.Atoi(query.Get("maxResults"))
		end := min(start+min(limit, f.pageLimit), len(f.names))
		items := make([]map[string]string, 0, end-start)
		for _, name := range f.names[start:end] {
			items = append(items, map[string]string{"name": name, "bucket": "bucket", "generation": "1", "size": "1"})
		}
		page := map[string]any{"kind": "storage#objects", "items": items}
		if end < len(f.names) {
			page["nextPageToken"] = strconv.Itoa(end)
		}
		_ = json.NewEncoder(response).Encode(page)
	case request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/b/bucket/o"):
		_, _ = io.Copy(io.Discard, request.Body)
		f.mu.Lock()
		f.uploads = append(f.uploads, query)
		f.mu.Unlock()
		_, _ = io.WriteString(response, `{"name":"key","bucket":"bucket","generation":"124","size":"3","crc32c":"Nks/tw=="}`)
	default:
		http.Error(response, request.Method+" "+request.URL.String(), http.StatusNotImplemented)
	}
}

// newFakeGCSProvider starts fake and returns an unauthenticated GCS provider for its "bucket".
func newFakeGCSProvider(t *testing.T, fake *fakeGCS) *gcsProvider {
	t.Helper()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	client, err := storage.NewClient(t.Context(), option.WithEndpoint(server.URL+"/storage/v1/"), option.WithoutAuthentication(), option.WithHTTPClient(server.Client()))
	if err != nil {
		t.Fatal(err)
	}
	provider := &gcsProvider{client: client, bucket: client.Bucket("bucket")}
	t.Cleanup(func() { _ = provider.Close() })
	return provider
}

// TestGCSListTokensResumeAfterShortPages checks that pages shorter than max-keys neither skip nor repeat objects.
func TestGCSListTokensResumeAfterShortPages(t *testing.T) {
	provider := newFakeGCSProvider(t, &fakeGCS{names: []string{"a", "b", "c", "d", "e", "f", "g"}, pageLimit: 2})
	var listed []string
	token := ""
	for range 10 {
		result, err := provider.List(t.Context(), "", "", token, 3)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Objects) > 3 {
			t.Fatalf("List() returned %d objects for max-keys 3", len(result.Objects))
		}
		for _, object := range result.Objects {
			listed = append(listed, object.Key)
		}
		if token = result.NextToken; token == "" {
			break
		}
	}
	if got := strings.Join(listed, ","); got != "a,b,c,d,e,f,g" {
		t.Fatalf("listed %s", got)
	}
}

// TestGCSListZeroMaxKeysReturnsEmptyPage checks that max-keys=0 makes no upstream request and keeps the caller's token.
func TestGCSListZeroMaxKeysReturnsEmptyPage(t *testing.T) {
	provider := newFakeGCSProvider(t, &fakeGCS{names: []string{"a"}, pageLimit: 1})
	result, err := provider.List(t.Context(), "", "", "token", 0)
	if err != nil || len(result.Objects) != 0 || len(result.Prefixes) != 0 || result.NextToken != "token" {
		t.Fatalf("List() = %#v, %v", result, err)
	}
}

// TestGCSPutAcceptsQuotedGenerationETags checks that the quoted ETags the gateway returns become GCS generation preconditions.
func TestGCSPutAcceptsQuotedGenerationETags(t *testing.T) {
	fake := &fakeGCS{}
	provider := newFakeGCSProvider(t, fake)
	for _, options := range []PutOptions{{IfMatch: `"123"`}, {IfNoneMatch: `"123"`}, {IfNoneMatch: "*"}} {
		info, err := provider.Put(t.Context(), "key", strings.NewReader("abc"), 3, options)
		if err != nil || info.ETag != "124" {
			t.Fatalf("Put(%#v) = %#v, %v", options, info, err)
		}
	}
	want := []string{"ifGenerationMatch=123", "ifGenerationNotMatch=123", "ifGenerationMatch=0"}
	for index, query := range fake.uploads {
		name, value, _ := strings.Cut(want[index], "=")
		if query.Get(name) != value {
			t.Errorf("upload %d query = %s; want %s", index, query.Encode(), want[index])
		}
	}
	if len(fake.uploads) != len(want) {
		t.Fatalf("uploads = %d", len(fake.uploads))
	}
	if _, err := provider.Put(t.Context(), "key", strings.NewReader("abc"), 3, PutOptions{IfMatch: `W/"123"`}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("weak ETag precondition error = %v", err)
	}
}
