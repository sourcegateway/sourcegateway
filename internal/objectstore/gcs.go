// Source Gateway <https://sourcegateway.dev>
// Copyright The Source Gateway Authors
// SPDX-License-Identifier: Apache-2.0

package objectstore

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/storage"
	"github.com/sourcegateway/sourcegateway/api/v1alpha1"
	"github.com/sourcegateway/sourcegateway/internal/config"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/api/transport"
)

// gcsProvider implements object storage against Google Cloud Storage.
type gcsProvider struct {
	client *storage.Client
	bucket *storage.BucketHandle
}

// NewGCS creates a Google Cloud Storage provider for backend.
func NewGCS(ctx context.Context, cfg *config.Config, credential config.Credential, backend v1alpha1.ObjectBackend) (ObjectProvider, error) {
	client, err := NewGCSClient(ctx, cfg, credential, backend)
	if err != nil {
		return nil, err
	}
	return &gcsProvider{client: client, bucket: client.Bucket(backend.Bucket)}, nil
}

// NewGCSClient creates a Google Cloud Storage client for backend with the
// credential it names, restricted to the credential's origin. cfg reads the
// credential's files. Close the client when done.
func NewGCSClient(ctx context.Context, cfg *config.Config, credential config.Credential, backend v1alpha1.ObjectBackend) (*storage.Client, error) {
	origin, err := ResolveOrigin(ctx, backend, credential)
	endpoint, endpointOrigin, endpointErr := config.NormalizeEndpoint(backend.Endpoint)
	if err != nil || endpointErr != nil || endpoint != backend.Endpoint || endpointOrigin != origin {
		return nil, fmt.Errorf("GCS endpoint is not permitted by the selected credential")
	}
	var options []option.ClientOption
	if credential.Kind == "gcsServiceAccount" {
		files, err := cfg.ReadCredentialFiles(backend.Credential, "service-account.json")
		if err != nil {
			return nil, err
		}
		options = append(options, option.WithAuthCredentialsJSON(option.ServiceAccount, files["service-account.json"]))
	}
	options = append(options, option.WithScopes(storage.ScopeReadWrite))
	httpClient, _, err := transport.NewHTTPClient(ctx, options...)
	if err != nil {
		return nil, err
	}
	httpClient.CheckRedirect = sameOriginRedirect
	storageOptions := []option.ClientOption{option.WithHTTPClient(httpClient)}
	if backend.Endpoint != "" {
		storageOptions = append(storageOptions, option.WithEndpoint(backend.Endpoint))
	}
	return storage.NewClient(ctx, storageOptions...)
}

// HeadBucket checks that the configured bucket is accessible.
func (p *gcsProvider) HeadBucket(ctx context.Context) error {
	_, err := p.bucket.Attrs(ctx)
	return gcsError(err)
}

// List returns one page of at most max objects and common prefixes, with a token that resumes after the last entry.
func (p *gcsProvider) List(ctx context.Context, prefix, delimiter, token string, max int32) (ListResult, error) {
	if max <= 0 {
		return ListResult{NextToken: token}, nil
	}
	var entries []*storage.ObjectAttrs
	nextToken, err := iterator.NewPager(p.bucket.Objects(ctx, &storage.Query{Prefix: prefix, Delimiter: delimiter}), int(max), token).NextPage(&entries)
	if err != nil {
		return ListResult{}, gcsError(err)
	}
	result := ListResult{NextToken: nextToken}
	for _, attrs := range entries {
		if attrs.Prefix != "" {
			result.Prefixes = append(result.Prefixes, attrs.Prefix)
		} else {
			result.Objects = append(result.Objects, objectInfo(attrs))
		}
	}
	return result, nil
}

// Head returns metadata for key.
func (p *gcsProvider) Head(ctx context.Context, key string) (ObjectInfo, error) {
	attrs, err := p.bucket.Object(key).Attrs(ctx)
	if err != nil {
		return ObjectInfo{}, gcsError(err)
	}
	return objectInfo(attrs), nil
}

// Get opens all or a byte range of key.
func (p *gcsProvider) Get(ctx context.Context, key, byteRange string) (io.ReadCloser, ObjectInfo, error) {
	object := p.bucket.Object(key)
	var reader *storage.Reader
	var err error
	if byteRange == "" {
		reader, err = object.NewReader(ctx)
	} else {
		rawStart, rawEnd, found := strings.Cut(strings.TrimPrefix(byteRange, "bytes="), "-")
		offset, startErr := strconv.ParseInt(rawStart, 10, 64)
		end, endErr := strconv.ParseInt(rawEnd, 10, 64)
		if !found || startErr != nil || endErr != nil || end < offset {
			return nil, ObjectInfo{}, fmt.Errorf("invalid range")
		}
		reader, err = object.NewRangeReader(ctx, offset, end-offset+1)
	}
	if err != nil {
		return nil, ObjectInfo{}, gcsError(err)
	}
	size := reader.Attrs.Size
	if byteRange != "" {
		rawStart, rawEnd, _ := strings.Cut(strings.TrimPrefix(byteRange, "bytes="), "-")
		start, _ := strconv.ParseInt(rawStart, 10, 64)
		end, _ := strconv.ParseInt(rawEnd, 10, 64)
		size = end - start + 1
	}
	return &mappedReadCloser{ReadCloser: reader, mapError: gcsError}, ObjectInfo{Key: key, Size: size, ETag: strconv.FormatInt(reader.Attrs.Generation, 10), LastModified: reader.Attrs.LastModified}, nil
}

// Put writes exactly size bytes to key subject to options.
func (p *gcsProvider) Put(ctx context.Context, key string, body io.Reader, size int64, options PutOptions) (ObjectInfo, error) {
	object, err := conditionedObject(p.bucket.Object(key).Retryer(storage.WithPolicy(storage.RetryNever)), options)
	if err != nil {
		return ObjectInfo{}, err
	}
	writeContext, cancel := context.WithCancel(ctx)
	defer cancel()
	writer := object.NewWriter(writeContext)
	writer.ContentType = options.ContentType
	writer.ChunkSize = 0
	if _, copyErr := io.CopyN(writer, body, size); copyErr != nil {
		cancel()
		_ = writer.Close()
		return ObjectInfo{}, gcsError(copyErr)
	}
	if err := writer.Close(); err != nil {
		return ObjectInfo{}, gcsError(err)
	}
	return objectInfo(writer.Attrs()), nil
}

// Close releases the provider's GCS client; the provider must not be used afterwards.
func (p *gcsProvider) Close() error {
	return p.client.Close()
}

// Delete removes key.
func (p *gcsProvider) Delete(ctx context.Context, key string) error {
	return gcsError(p.bucket.Object(key).Retryer(storage.WithPolicy(storage.RetryNever)).Delete(ctx))
}

// Copy copies an object within the bucket subject to options.
func (p *gcsProvider) Copy(ctx context.Context, source, destination string, options PutOptions) (ObjectInfo, error) {
	destinationObject, err := conditionedObject(p.bucket.Object(destination).Retryer(storage.WithPolicy(storage.RetryNever)), options)
	if err != nil {
		return ObjectInfo{}, err
	}
	sourceObject, err := conditionedCopySource(p.bucket.Object(source).Retryer(storage.WithPolicy(storage.RetryNever)), options)
	if err != nil {
		return ObjectInfo{}, err
	}
	attrs, err := destinationObject.CopierFrom(sourceObject).Run(ctx)
	if err != nil {
		return ObjectInfo{}, gcsError(err)
	}
	return objectInfo(attrs), nil
}

// conditionedObject applies destination preconditions to an object handle.
func conditionedObject(object *storage.ObjectHandle, options PutOptions) (*storage.ObjectHandle, error) {
	if options.IfMatch != "" && options.IfNoneMatch != "" {
		return nil, ErrPreconditionFailed
	}
	if options.IfMatch != "" {
		if options.IfMatch == "*" {
			object = object.If(storage.Conditions{GenerationNotMatch: 0})
		} else {
			generation, err := strconv.ParseInt(strings.Trim(options.IfMatch, `"`), 10, 64)
			if err != nil {
				return nil, ErrPreconditionFailed
			}
			object = object.If(storage.Conditions{GenerationMatch: generation})
		}
	} else if options.IfNoneMatch != "" {
		if options.IfNoneMatch == "*" {
			object = object.If(storage.Conditions{DoesNotExist: true})
		} else {
			generation, err := strconv.ParseInt(strings.Trim(options.IfNoneMatch, `"`), 10, 64)
			if err != nil {
				return nil, ErrPreconditionFailed
			}
			object = object.If(storage.Conditions{GenerationNotMatch: generation})
		}
	}
	return object, nil
}

// conditionedCopySource applies copy-source preconditions to an object handle.
func conditionedCopySource(object *storage.ObjectHandle, options PutOptions) (*storage.ObjectHandle, error) {
	if options.CopySourceIfMatch != "" && options.CopySourceIfNoneMatch != "" {
		return nil, ErrPreconditionFailed
	}
	if options.CopySourceIfMatch != "" {
		if options.CopySourceIfMatch != "*" {
			generation, err := strconv.ParseInt(strings.Trim(options.CopySourceIfMatch, `"`), 10, 64)
			if err != nil {
				return nil, ErrPreconditionFailed
			}
			object = object.If(storage.Conditions{GenerationMatch: generation})
		}
	} else if options.CopySourceIfNoneMatch == "*" {
		return nil, ErrPreconditionFailed
	} else if options.CopySourceIfNoneMatch != "" {
		generation, err := strconv.ParseInt(strings.Trim(options.CopySourceIfNoneMatch, `"`), 10, 64)
		if err != nil {
			return nil, ErrPreconditionFailed
		}
		object = object.If(storage.Conditions{GenerationNotMatch: generation})
	}
	return object, nil
}

// objectInfo translates GCS attributes into provider-neutral metadata.
func objectInfo(attrs *storage.ObjectAttrs) ObjectInfo {
	modified := attrs.Updated
	if modified.IsZero() {
		modified = time.Now()
	}
	return ObjectInfo{Key: attrs.Name, Size: attrs.Size, ETag: strconv.FormatInt(attrs.Generation, 10), LastModified: modified}
}

// gcsError converts GCS errors that callers need to tell apart, such as a
// missing object, into this package's errors like ErrNotFound, so callers can
// check them with errors.Is without knowing the cloud. The original error is
// kept for its message. Other errors are returned unchanged.
func gcsError(err error) error {
	if errors.Is(err, storage.ErrObjectNotExist) {
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	}
	var googleError *googleapi.Error
	if !errors.As(err, &googleError) {
		return err
	}
	switch googleError.Code {
	case http.StatusNotFound:
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	case http.StatusPreconditionFailed:
		return fmt.Errorf("%w: %w", ErrPreconditionFailed, err)
	case http.StatusRequestedRangeNotSatisfiable:
		return fmt.Errorf("%w: %w", ErrInvalidRange, err)
	}
	return err
}
