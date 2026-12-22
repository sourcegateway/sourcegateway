// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package objectstore

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"cloud.google.com/go/storage"
	"github.com/aws/smithy-go"
	"github.com/sourcegateway/sourcegateway/api/v1alpha1"
	"github.com/sourcegateway/sourcegateway/internal/config"
	"google.golang.org/api/googleapi"
)

// TestCredentialRevisionTracksRotationAndOptionalSessionToken verifies credential hashing.
func TestCredentialRevisionTracksRotationAndOptionalSessionToken(t *testing.T) {
	root := t.TempDir()
	credentialDirectory := filepath.Join(root, "object")
	if err := os.Mkdir(credentialDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	writeCredential := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(credentialDirectory, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCredential("access-key-id", "first")
	writeCredential("secret-access-key", "secret")
	cfg := &config.Config{
		CredentialsDirectory: root,
		Credentials: config.Credentials{ObjectStorageBucket: map[string]config.Credential{
			"object": {Kind: "awsAccessKey", Namespaces: []string{"agents"}, Origin: "https://s3.us-east-1.amazonaws.com"},
		}},
	}
	backend := v1alpha1.ObjectBackend{Credential: "object"}
	first, err := CredentialRevision(cfg, "agents", backend)
	if err != nil {
		t.Fatal(err)
	}
	writeCredential("access-key-id", "rotated")
	second, err := CredentialRevision(cfg, "agents", backend)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("credential rotation did not change the provider revision")
	}
}

// TestResolveOriginDefaultsAWSAndGCS checks provider defaults and exact overrides.
func TestResolveOriginDefaultsAWSAndGCS(t *testing.T) {
	tests := []struct {
		name       string
		backend    v1alpha1.ObjectBackend
		credential config.Credential
		want       string
		valid      bool
	}{
		{name: "AWS dual stack", backend: v1alpha1.ObjectBackend{Provider: "s3", Region: "us-east-1"}, credential: config.Credential{Kind: "awsDefault"}, want: "https://s3.dualstack.us-east-1.amazonaws.com", valid: true},
		{name: "AWS China partition", backend: v1alpha1.ObjectBackend{Provider: "s3", Region: "cn-north-1"}, credential: config.Credential{Kind: "awsDefault"}, want: "https://s3.dualstack.cn-north-1.amazonaws.com.cn", valid: true},
		{name: "custom S3", backend: v1alpha1.ObjectBackend{Provider: "s3", Region: "us-east-1"}, credential: config.Credential{Kind: "awsAccessKey", Origin: "http://127.0.0.1:8333"}, want: "http://127.0.0.1:8333", valid: true},
		{name: "GCS", backend: v1alpha1.ObjectBackend{Provider: "gcs"}, credential: config.Credential{Kind: "gcsDefault", Origin: "https://storage.googleapis.com"}, want: "https://storage.googleapis.com", valid: true},
		{name: "AWS credential with GCS", backend: v1alpha1.ObjectBackend{Provider: "gcs"}, credential: config.Credential{Kind: "awsDefault"}},
		{name: "GCS credential with S3", backend: v1alpha1.ObjectBackend{Provider: "s3", Region: "us-east-1"}, credential: config.Credential{Kind: "gcsDefault", Origin: "https://storage.googleapis.com"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := ResolveOrigin(t.Context(), test.backend, test.credential)
			if (err == nil) != test.valid || got != test.want {
				t.Fatalf("ResolveOrigin() = %q, %v; want %q, valid %t", got, err, test.want, test.valid)
			}
		})
	}
}

// TestS3ProviderPreservesEndpointPath checks the base URL passed to the AWS SDK.
func TestS3ProviderPreservesEndpointPath(t *testing.T) {
	paths := make(chan string, 1)
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		paths <- request.URL.Path
		response.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	root := t.TempDir()
	directory := filepath.Join(root, "object")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"access-key-id": "access", "secret-access-key": "secret"} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{
		CredentialsDirectory: root,
		Credentials: config.Credentials{ObjectStorageBucket: map[string]config.Credential{
			"object": {Kind: "awsAccessKey", Namespaces: []string{"agents"}, Origin: server.URL},
		}},
	}
	backend := v1alpha1.ObjectBackend{Provider: "s3", Endpoint: server.URL + "/api", Region: "us-east-1", Bucket: "bucket", Credential: "object"}
	provider, err := NewS3(t.Context(), cfg, "agents", backend)
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.HeadBucket(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, want := <-paths, "/api/bucket"; got != want {
		t.Fatalf("request path = %q; want %q", got, want)
	}
}

// TestGCSConditionsRejectNonAtomicOrInvalidCombinations verifies safe preconditions.
func TestGCSConditionsRejectNonAtomicOrInvalidCombinations(t *testing.T) {
	object := (&storage.Client{}).Bucket("bucket").Object("object")
	if _, err := conditionedObject(object, PutOptions{IfMatch: "1", IfNoneMatch: "2"}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("conflicting destination conditions returned %v", err)
	}
	if _, err := conditionedObject(object, PutOptions{IfMatch: "not-a-generation"}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("invalid destination generation returned %v", err)
	}
	if _, err := conditionedCopySource(object, PutOptions{CopySourceIfNoneMatch: "*"}); !errors.Is(err, ErrPreconditionFailed) {
		t.Fatalf("copy source If-None-Match * returned %v", err)
	}
}

// TestCrossOriginRedirectIsRejected verifies credential-safe redirect handling.
func TestCrossOriginRedirectIsRejected(t *testing.T) {
	original := &http.Request{URL: &url.URL{Scheme: "https", Host: "storage.example"}}
	same := &http.Request{URL: &url.URL{Scheme: "https", Host: "storage.example", Path: "/next"}}
	other := &http.Request{URL: &url.URL{Scheme: "https", Host: "credentials.example"}}
	if err := sameOriginRedirect(same, []*http.Request{original}); err != nil {
		t.Fatalf("same-origin redirect rejected: %v", err)
	}
	if err := sameOriginRedirect(other, []*http.Request{original}); err == nil {
		t.Fatal("cross-origin redirect unexpectedly allowed")
	}
}

// providerErrorCase describes one SDK error and the objectstore sentinel it should match.
type providerErrorCase struct {
	name string
	err  error
	want error
}

// assertProviderErrorMapping checks sentinel matching and that the SDK error stays wrapped.
func assertProviderErrorMapping(t *testing.T, mapError func(error) error, tests []providerErrorCase) {
	t.Helper()
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := mapError(test.err)
			if !errors.Is(got, test.err) {
				t.Fatalf("mapped error %v no longer wraps %v", got, test.err)
			}
			for _, sentinel := range []error{ErrNotFound, ErrPreconditionFailed, ErrConditionalRequestConflict, ErrInvalidRange} {
				if matched := errors.Is(got, sentinel); matched != errors.Is(sentinel, test.want) {
					t.Fatalf("errors.Is(%v, %v) = %t", got, sentinel, matched)
				}
			}
		})
	}
}

// TestS3ErrorMapsSDKErrorsToSentinels checks the S3 error codes recognised as objectstore sentinels.
func TestS3ErrorMapsSDKErrorsToSentinels(t *testing.T) {
	apiError := func(code string) error {
		return fmt.Errorf("operation error S3: %w", &smithy.GenericAPIError{Code: code, Message: "detail"})
	}
	assertProviderErrorMapping(t, s3Error, []providerErrorCase{
		{name: "NoSuchKey", err: apiError("NoSuchKey"), want: ErrNotFound},
		{name: "NotFound", err: apiError("NotFound"), want: ErrNotFound},
		{name: "404", err: apiError("404"), want: ErrNotFound},
		{name: "NoSuchBucket", err: apiError("NoSuchBucket")},
		{name: "PreconditionFailed", err: apiError("PreconditionFailed"), want: ErrPreconditionFailed},
		{name: "412", err: apiError("412"), want: ErrPreconditionFailed},
		{name: "ConditionalRequestConflict", err: apiError("ConditionalRequestConflict"), want: ErrConditionalRequestConflict},
		{name: "409", err: apiError("409")},
		{name: "BucketNotEmpty", err: apiError("BucketNotEmpty")},
		{name: "InvalidRange", err: apiError("InvalidRange"), want: ErrInvalidRange},
		{name: "416", err: apiError("416"), want: ErrInvalidRange},
		{name: "AccessDenied", err: apiError("AccessDenied")},
		{name: "403", err: apiError("403")},
		{name: "not an API error", err: errors.New("connection reset")},
	})
	if s3Error(nil) != nil {
		t.Fatal("nil error was mapped to a failure")
	}
}

// TestGCSErrorMapsSDKErrorsToSentinels checks the GCS errors recognised as objectstore sentinels.
func TestGCSErrorMapsSDKErrorsToSentinels(t *testing.T) {
	apiError := func(code int) error {
		return fmt.Errorf("storage: %w", &googleapi.Error{Code: code, Message: "detail"})
	}
	assertProviderErrorMapping(t, gcsError, []providerErrorCase{
		{name: "object does not exist", err: storage.ErrObjectNotExist, want: ErrNotFound},
		{name: "wrapped object does not exist", err: fmt.Errorf("wrapper: %w", storage.ErrObjectNotExist), want: ErrNotFound},
		{name: "object 404", err: apiError(http.StatusNotFound), want: ErrNotFound},
		{name: "bucket 404", err: fmt.Errorf("%w: %w", storage.ErrBucketNotExist, &googleapi.Error{Code: http.StatusNotFound}), want: ErrNotFound},
		{name: "412", err: apiError(http.StatusPreconditionFailed), want: ErrPreconditionFailed},
		{name: "409", err: apiError(http.StatusConflict)},
		{name: "416", err: apiError(http.StatusRequestedRangeNotSatisfiable), want: ErrInvalidRange},
		{name: "403", err: apiError(http.StatusForbidden)},
		{name: "bare bucket does not exist", err: storage.ErrBucketNotExist},
		{name: "not an API error", err: errors.New("connection reset")},
	})
	if gcsError(nil) != nil {
		t.Fatal("nil error was mapped to a failure")
	}
}

// TestMappedReadCloserMapsBodyErrors checks that streamed body errors are mapped while EOF is preserved.
func TestMappedReadCloserMapsBodyErrors(t *testing.T) {
	body := &mappedReadCloser{ReadCloser: io.NopCloser(&failingReader{err: storage.ErrObjectNotExist}), mapError: gcsError}
	if _, err := body.Read(make([]byte, 1)); !errors.Is(err, ErrNotFound) || !errors.Is(err, storage.ErrObjectNotExist) {
		t.Fatalf("body error = %v; want objectstore and SDK not-found", err)
	}
	body = &mappedReadCloser{ReadCloser: io.NopCloser(&failingReader{err: io.EOF}), mapError: s3Error}
	if _, err := body.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || errors.Unwrap(err) != nil {
		t.Fatalf("body EOF = %v; want io.EOF unwrapped", err)
	}
}

// failingReader returns a fixed error from every read.
type failingReader struct {
	err error
}

// Read returns the reader's fixed error without data.
func (r *failingReader) Read([]byte) (int, error) {
	return 0, r.err
}
