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
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

// s3Request records the parts of one fake S3 request that the tests inspect.
type s3Request struct {
	method      string
	query       string
	length      int64
	body        string
	ifMatch     string
	ifNoneMatch string
}

// fakeS3 is an httptest S3 endpoint that records requests and answers through respond.
type fakeS3 struct {
	mu       sync.Mutex
	requests []s3Request
	respond  func(http.ResponseWriter, s3Request)
}

// ServeHTTP records the request and delegates the response.
func (f *fakeS3) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(request.Body)
	recorded := s3Request{
		method: request.Method, query: request.URL.RawQuery, length: int64(len(body)), body: string(body),
		ifMatch: request.Header.Get("If-Match"), ifNoneMatch: request.Header.Get("If-None-Match"),
	}
	f.mu.Lock()
	f.requests = append(f.requests, recorded)
	f.mu.Unlock()
	f.respond(response, recorded)
}

// summary lists each recorded request as its method, operation, and body length.
func (f *fakeS3) summary() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	lines := make([]string, 0, len(f.requests))
	for _, request := range f.requests {
		operation, _, _ := strings.Cut(request.query, "&x-id=")
		lines = append(lines, fmt.Sprintf("%s %s %d", request.method, operation, request.length))
	}
	return lines
}

// newFakeS3Provider starts fake and returns an anonymous S3 provider for its "bucket".
func newFakeS3Provider(t *testing.T, fake *fakeS3) *s3Provider {
	t.Helper()
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)
	client := s3.New(s3.Options{
		BaseEndpoint: aws.String(server.URL), Region: "us-east-1", UsePathStyle: true,
		Credentials: aws.AnonymousCredentials{}, HTTPClient: server.Client(),
	})
	return &s3Provider{client: client, bucket: "bucket"}
}

// TestS3ListReturnsTokenOnlyWhenTruncated checks that a stray continuation token on a final page is ignored.
func TestS3ListReturnsTokenOnlyWhenTruncated(t *testing.T) {
	for _, truncated := range []bool{true, false} {
		t.Run(fmt.Sprint("truncated=", truncated), func(t *testing.T) {
			provider := newFakeS3Provider(t, &fakeS3{respond: func(response http.ResponseWriter, _ s3Request) {
				response.Header().Set("Content-Type", "application/xml")
				_, _ = fmt.Fprintf(response, `<ListBucketResult><IsTruncated>%t</IsTruncated><NextContinuationToken>next</NextContinuationToken><Contents><Key>a</Key><ETag>"e"</ETag><Size>1</Size></Contents></ListBucketResult>`, truncated)
			}})
			result, err := provider.List(t.Context(), "", "", "", 1)
			if err != nil {
				t.Fatal(err)
			}
			want := ""
			if truncated {
				want = "next"
			}
			if result.NextToken != want || len(result.Objects) != 1 || result.Objects[0].Key != "a" {
				t.Fatalf("List() = %#v; want token %q", result, want)
			}
		})
	}
}

// TestS3PartSize checks the part plan for S3's 10,000-part limit.
func TestS3PartSize(t *testing.T) {
	tests := []struct {
		size, want int64
	}{
		{size: maximumS3PutSize + 1, want: minimumS3PartSize},
		{size: minimumS3PartSize * maximumS3Parts, want: minimumS3PartSize},
		{size: minimumS3PartSize*maximumS3Parts + 1, want: minimumS3PartSize + 1},
		{size: 5 << 40, want: (5<<40 + maximumS3Parts - 1) / maximumS3Parts},
	}
	for _, test := range tests {
		got := s3PartSize(test.size)
		if got != test.want || (test.size+got-1)/got > maximumS3Parts {
			t.Errorf("s3PartSize(%d) = %d, want %d", test.size, got, test.want)
		}
	}
}

// multipartResponder answers the S3 multipart operations, failing completion with completeStatus when it is set.
func multipartResponder(completeStatus int, completeCode string) func(http.ResponseWriter, s3Request) {
	return func(response http.ResponseWriter, request s3Request) {
		response.Header().Set("Content-Type", "application/xml")
		switch {
		case request.method == http.MethodPost && strings.HasPrefix(request.query, "uploads"):
			_, _ = io.WriteString(response, `<InitiateMultipartUploadResult><Bucket>bucket</Bucket><Key>key</Key><UploadId>upload-1</UploadId></InitiateMultipartUploadResult>`)
		case request.method == http.MethodPut:
			response.Header().Set("ETag", fmt.Sprintf(`"part-%d"`, request.length))
		case request.method == http.MethodPost && completeStatus != 0:
			response.WriteHeader(completeStatus)
			_, _ = fmt.Fprintf(response, `<Error><Code>%s</Code><Message>detail</Message></Error>`, completeCode)
		case request.method == http.MethodPost:
			_, _ = io.WriteString(response, `<CompleteMultipartUploadResult><Bucket>bucket</Bucket><Key>key</Key><ETag>"combined-3"</ETag></CompleteMultipartUploadResult>`)
		case request.method == http.MethodDelete:
			response.WriteHeader(http.StatusNoContent)
		}
	}
}

// TestS3PutMultipartUploadsPartsAndCompletesConditionally checks the part sequence and conditional completion.
func TestS3PutMultipartUploadsPartsAndCompletesConditionally(t *testing.T) {
	fake := &fakeS3{respond: multipartResponder(0, "")}
	provider := newFakeS3Provider(t, fake)
	info, err := provider.putMultipart(t.Context(), "key", strings.NewReader("abcdefghij"), 10, 4, PutOptions{ContentType: "text/plain", IfNoneMatch: "*"})
	if err != nil {
		t.Fatal(err)
	}
	if info.ETag != `"combined-3"` || info.Size != 10 {
		t.Fatalf("putMultipart() = %#v", info)
	}
	want := []string{"POST uploads= 0", "PUT partNumber=1&uploadId=upload-1 4", "PUT partNumber=2&uploadId=upload-1 4", "PUT partNumber=3&uploadId=upload-1 2"}
	got := fake.summary()
	if len(got) != len(want)+1 || strings.Join(got[:len(want)], "\n") != strings.Join(want, "\n") || !strings.HasPrefix(got[len(want)], "POST uploadId=upload-1 ") {
		t.Fatalf("requests =\n%s", strings.Join(got, "\n"))
	}
	complete := fake.requests[len(fake.requests)-1]
	if complete.ifNoneMatch != "*" || complete.ifMatch != "" || !strings.Contains(complete.body, `<ETag>&#34;part-2&#34;</ETag><PartNumber>3</PartNumber>`) {
		t.Fatalf("completion = %#v", complete)
	}
	if parts := fake.requests[1].body + "|" + fake.requests[2].body + "|" + fake.requests[3].body; parts != "abcd|efgh|ij" {
		t.Fatalf("part bodies = %s", parts)
	}
}

// TestS3PutMultipartAbortsWithoutRetryingCompletion checks that failed completions are sent once and the upload is aborted.
func TestS3PutMultipartAbortsWithoutRetryingCompletion(t *testing.T) {
	tests := []struct {
		name   string
		status int
		code   string
		want   error
	}{
		{name: "precondition failed", status: http.StatusPreconditionFailed, code: "PreconditionFailed", want: ErrPreconditionFailed},
		{name: "conditional conflict", status: http.StatusConflict, code: "ConditionalRequestConflict", want: ErrConditionalRequestConflict},
		{name: "retryable server error", status: http.StatusInternalServerError, code: "InternalError"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeS3{respond: multipartResponder(test.status, test.code)}
			provider := newFakeS3Provider(t, fake)
			_, err := provider.putMultipart(t.Context(), "key", strings.NewReader("abcdef"), 6, 4, PutOptions{IfMatch: `"etag"`})
			if err == nil || test.want != nil && !errors.Is(err, test.want) {
				t.Fatalf("putMultipart() error = %v; want %v", err, test.want)
			}
			got := fake.summary()
			if len(got) != 5 || !strings.HasPrefix(got[3], "POST uploadId=upload-1 ") || got[4] != "DELETE uploadId=upload-1 0" {
				t.Fatalf("requests =\n%s", strings.Join(got, "\n"))
			}
			if fake.requests[3].ifMatch != `"etag"` {
				t.Fatalf("completion If-Match = %q", fake.requests[3].ifMatch)
			}
		})
	}
}

// TestS3PutMultipartAbortsShortBody checks that a body ending before size aborts the upload after the failed part.
func TestS3PutMultipartAbortsShortBody(t *testing.T) {
	fake := &fakeS3{respond: multipartResponder(0, "")}
	provider := newFakeS3Provider(t, fake)
	if _, err := provider.putMultipart(t.Context(), "key", strings.NewReader("abcdef"), 10, 4, PutOptions{}); err == nil {
		t.Fatal("putMultipart() accepted a short body")
	}
	got := fake.summary()
	if len(got) == 0 || got[len(got)-1] != "DELETE uploadId=upload-1 0" {
		t.Fatalf("requests =\n%s", strings.Join(got, "\n"))
	}
	for _, line := range got {
		if strings.HasPrefix(line, "POST uploadId=") {
			t.Fatalf("short body was completed:\n%s", strings.Join(got, "\n"))
		}
	}
}
