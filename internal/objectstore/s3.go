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
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/sourcegateway/sourcegateway/api/v1alpha1"
	"github.com/sourcegateway/sourcegateway/internal/config"
)

const (
	// maximumS3PutSize is the largest object S3 accepts in one PutObject request.
	maximumS3PutSize = 5 << 30
	// minimumS3PartSize is the smallest part size used for multipart writes.
	minimumS3PartSize = 16 << 20
	// maximumS3Parts is the largest number of parts S3 accepts in one multipart upload.
	maximumS3Parts = 10_000
	// s3AbortTimeout bounds cleanup of a failed multipart upload.
	s3AbortTimeout = 10 * time.Second
)

// s3Provider implements object storage against an S3-compatible service.
type s3Provider struct {
	client *s3.Client
	bucket string
}

// NewS3 creates an S3-compatible provider for backend.
func NewS3(ctx context.Context, cfg *config.Config, credential config.Credential, backend v1alpha1.ObjectBackend) (ObjectProvider, error) {
	client, err := NewS3Client(ctx, cfg, credential, backend)
	if err != nil {
		return nil, err
	}
	return &s3Provider{client: client, bucket: backend.Bucket}, nil
}

// NewS3Client creates an S3 client for backend with the credential it names,
// restricted to the credential's origin and same-origin redirects. cfg reads
// the credential's files.
func NewS3Client(ctx context.Context, cfg *config.Config, credential config.Credential, backend v1alpha1.ObjectBackend) (*s3.Client, error) {
	origin, err := ResolveOrigin(ctx, backend, credential)
	endpoint, endpointOrigin, endpointErr := config.NormalizeEndpoint(backend.Endpoint)
	if err != nil || endpointErr != nil || endpoint != backend.Endpoint || endpointOrigin != origin {
		return nil, fmt.Errorf("S3 endpoint is not permitted by the selected credential")
	}
	if backend.Region == "" {
		return nil, fmt.Errorf("S3 region is required")
	}
	httpClient := &http.Client{Transport: http.DefaultTransport, CheckRedirect: sameOriginRedirect}
	options := []func(*awsconfig.LoadOptions) error{awsconfig.WithRegion(backend.Region), awsconfig.WithHTTPClient(httpClient)}
	if credential.Kind == "awsAccessKey" {
		files, err := cfg.ReadCredentialFiles(backend.Credential, "access-key-id", "secret-access-key", "session-token")
		if errors.Is(err, os.ErrNotExist) {
			files, err = cfg.ReadCredentialFiles(backend.Credential, "access-key-id", "secret-access-key")
		}
		if err != nil {
			return nil, err
		}
		options = append(options, awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(
			strings.TrimSpace(string(files["access-key-id"])), strings.TrimSpace(string(files["secret-access-key"])), strings.TrimSpace(string(files["session-token"])),
		)))
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, options...)
	if err != nil {
		return nil, err
	}
	return s3.NewFromConfig(awsCfg, func(options *s3.Options) {
		options.UsePathStyle = true
		if backend.Endpoint != "" {
			options.BaseEndpoint = aws.String(backend.Endpoint)
		}
	}), nil
}

// HeadBucket checks that the configured bucket is accessible.
func (p *s3Provider) HeadBucket(ctx context.Context) error {
	_, err := p.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(p.bucket)})
	return s3Error(err)
}

// List returns one page of objects and common prefixes.
func (p *s3Provider) List(ctx context.Context, prefix, delimiter, token string, max int32) (ListResult, error) {
	output, err := p.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket: aws.String(p.bucket), Prefix: aws.String(prefix), Delimiter: aws.String(delimiter),
		ContinuationToken: optionalString(token), MaxKeys: aws.Int32(max),
	})
	if err != nil {
		return ListResult{}, s3Error(err)
	}
	result := ListResult{}
	if aws.ToBool(output.IsTruncated) {
		result.NextToken = aws.ToString(output.NextContinuationToken)
	}
	for _, object := range output.Contents {
		result.Objects = append(result.Objects, ObjectInfo{
			Key: aws.ToString(object.Key), Size: aws.ToInt64(object.Size), ETag: aws.ToString(object.ETag), LastModified: aws.ToTime(object.LastModified),
		})
	}
	for _, prefix := range output.CommonPrefixes {
		result.Prefixes = append(result.Prefixes, aws.ToString(prefix.Prefix))
	}
	return result, nil
}

// Head returns metadata for key.
func (p *s3Provider) Head(ctx context.Context, key string) (ObjectInfo, error) {
	output, err := p.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(p.bucket), Key: aws.String(key)})
	if err != nil {
		return ObjectInfo{}, s3Error(err)
	}
	return ObjectInfo{Key: key, Size: aws.ToInt64(output.ContentLength), ETag: aws.ToString(output.ETag), LastModified: aws.ToTime(output.LastModified)}, nil
}

// Get opens all or a byte range of key.
func (p *s3Provider) Get(ctx context.Context, key, byteRange string) (io.ReadCloser, ObjectInfo, error) {
	output, err := p.client.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(p.bucket), Key: aws.String(key), Range: optionalString(byteRange)})
	if err != nil {
		return nil, ObjectInfo{}, s3Error(err)
	}
	return &mappedReadCloser{ReadCloser: output.Body, mapError: s3Error}, ObjectInfo{Key: key, Size: aws.ToInt64(output.ContentLength), ETag: aws.ToString(output.ETag), LastModified: aws.ToTime(output.LastModified), ContentRange: aws.ToString(output.ContentRange)}, nil
}

// Put writes exactly size bytes to key subject to options, switching to a multipart upload above S3's single-request limit.
func (p *s3Provider) Put(ctx context.Context, key string, body io.Reader, size int64, options PutOptions) (ObjectInfo, error) {
	if size > maximumS3PutSize {
		return p.putMultipart(ctx, key, body, size, s3PartSize(size), options)
	}
	output, err := p.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(p.bucket), Key: aws.String(key), Body: body, ContentLength: aws.Int64(size),
		ContentType: optionalString(options.ContentType), IfMatch: optionalString(options.IfMatch), IfNoneMatch: optionalString(options.IfNoneMatch),
	}, streamingUpload)
	if err != nil {
		return ObjectInfo{}, s3Error(err)
	}
	return ObjectInfo{Key: key, Size: size, ETag: aws.ToString(output.ETag), LastModified: time.Now()}, nil
}

// putMultipart streams size bytes to key as consecutive partSize parts and commits them with options' preconditions.
func (p *s3Provider) putMultipart(ctx context.Context, key string, body io.Reader, size, partSize int64, options PutOptions) (info ObjectInfo, err error) {
	created, err := p.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(p.bucket), Key: aws.String(key), ContentType: optionalString(options.ContentType),
	}, streamingUpload)
	if err != nil {
		return ObjectInfo{}, s3Error(err)
	}
	defer func() {
		if err != nil {
			// Release the staged parts even when the request context has already ended.
			abortContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), s3AbortTimeout)
			defer cancel()
			_, _ = p.client.AbortMultipartUpload(abortContext, &s3.AbortMultipartUploadInput{Bucket: aws.String(p.bucket), Key: aws.String(key), UploadId: created.UploadId})
		}
	}()
	var parts []types.CompletedPart
	for offset, number := int64(0), int32(1); offset < size; offset, number = offset+partSize, number+1 {
		length := min(partSize, size-offset)
		uploaded, uploadErr := p.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(p.bucket), Key: aws.String(key), UploadId: created.UploadId, PartNumber: aws.Int32(number),
			Body: io.LimitReader(body, length), ContentLength: aws.Int64(length),
		}, streamingUpload)
		if uploadErr != nil {
			return ObjectInfo{}, s3Error(uploadErr)
		}
		parts = append(parts, types.CompletedPart{ETag: uploaded.ETag, PartNumber: aws.Int32(number)})
	}
	completed, err := p.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(p.bucket), Key: aws.String(key), UploadId: created.UploadId, MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
		IfMatch: optionalString(options.IfMatch), IfNoneMatch: optionalString(options.IfNoneMatch),
	}, streamingUpload)
	if err != nil {
		return ObjectInfo{}, s3Error(err)
	}
	return ObjectInfo{Key: key, Size: size, ETag: aws.ToString(completed.ETag), LastModified: time.Now()}, nil
}

// s3PartSize chooses a part size that fits size within S3's part-count limit without tiny parts.
func s3PartSize(size int64) int64 {
	return max(minimumS3PartSize, (size+maximumS3Parts-1)/maximumS3Parts)
}

// streamingUpload configures one write so an unseekable body is sent once, without retries, buffering, or payload hashing.
func streamingUpload(options *s3.Options) {
	options.Retryer = aws.NopRetryer{}
	options.RequestChecksumCalculation = aws.RequestChecksumCalculationWhenRequired
	options.APIOptions = append(options.APIOptions, v4.SwapComputePayloadSHA256ForUnsignedPayloadMiddleware)
}

// Delete removes key.
func (p *s3Provider) Delete(ctx context.Context, key string) error {
	_, err := p.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(p.bucket), Key: aws.String(key)}, func(options *s3.Options) {
		options.Retryer = aws.NopRetryer{}
	})
	return s3Error(err)
}

// Copy copies an object within the bucket subject to options.
func (p *s3Provider) Copy(ctx context.Context, source, destination string, options PutOptions) (ObjectInfo, error) {
	copySource := url.PathEscape(p.bucket + "/" + source)
	output, err := p.client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket: aws.String(p.bucket), Key: aws.String(destination), CopySource: aws.String(copySource),
		IfMatch: optionalString(options.IfMatch), IfNoneMatch: optionalString(options.IfNoneMatch),
		CopySourceIfMatch: optionalString(options.CopySourceIfMatch), CopySourceIfNoneMatch: optionalString(options.CopySourceIfNoneMatch),
	}, func(options *s3.Options) { options.Retryer = aws.NopRetryer{} })
	if err != nil {
		return ObjectInfo{}, s3Error(err)
	}
	return ObjectInfo{Key: destination, ETag: aws.ToString(output.CopyObjectResult.ETag), LastModified: aws.ToTime(output.CopyObjectResult.LastModified)}, nil
}

// optionalString converts an empty value to nil for AWS request fields.
func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return aws.String(value)
}

// s3Error converts S3 errors that callers need to tell apart, such as a
// missing object, into this package's errors like ErrNotFound, so callers can
// check them with errors.Is without knowing the cloud. The original error is
// kept for its message. Other errors are returned unchanged.
func s3Error(err error) error {
	var apiError smithy.APIError
	if !errors.As(err, &apiError) {
		return err
	}
	switch apiError.ErrorCode() {
	case "NoSuchKey", "NotFound", "404":
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	case "PreconditionFailed", "412":
		return fmt.Errorf("%w: %w", ErrPreconditionFailed, err)
	case "ConditionalRequestConflict":
		return fmt.Errorf("%w: %w", ErrConditionalRequestConflict, err)
	case "InvalidRange", "416":
		return fmt.Errorf("%w: %w", ErrInvalidRange, err)
	}
	return err
}
