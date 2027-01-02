package vfs

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultS3Region             = "us-east-1"
	s3UnsignedPayload           = "UNSIGNED-PAYLOAD"
	s3EmptyPayloadHash          = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	s3ServiceName               = "s3"
	s3SigV4Algorithm            = "AWS4-HMAC-SHA256"
	s3HeaderAmzDate             = "X-Amz-Date"
	s3HeaderAmzSHA256           = "X-Amz-Content-Sha256"
	s3HeaderHost                = "Host"
	s3AmzDateFormat             = "20060102T150405Z"
	s3AmzDateStampFmt           = "20060102"
	s3MaxListReadLimit          = 16 << 20
	s3DefaultMultipartThreshold = int64(5) << 30 // 5 GiB single-PUT S3 limit
	s3DefaultMultipartPartSize  = int64(64) << 20
	s3MaxMultipartParts         = 10000
	s3SinglePassHashLimit       = int64(16) << 20
	schemeS3Prefix              = "s3://"
	listType2QueryKey           = "list-type"
	listType2QueryValue         = "2"
)

// S3Config configures an S3, MinIO, or COS-compatible VFS backend.
type S3Config struct {
	HTTPClient         *http.Client
	Profile            string
	Endpoint           string
	Bucket             string
	Prefix             string
	Region             string
	AccessKeyID        string
	SecretAccessKey    string
	MultipartThreshold int64
	MultipartPartSize  int64
	PathStyle          bool
}

// S3 implements FS against an S3-compatible object store with pure-Go SigV4 signing.
type S3 struct {
	client             *http.Client
	endpointURL        *url.URL
	profile            string
	bucket             string
	prefix             string
	region             string
	accessKeyID        string
	secretAccessKey    string
	multipartThreshold int64
	multipartPartSize  int64
	pathStyle          bool
}

// NewS3 constructs a new S3 VFS backend.
func NewS3(cfg S3Config) (*S3, error) {
	profile := strings.TrimSpace(cfg.Profile)
	if profile != "" && !reResourceProfile.MatchString(profile) {
		return nil, fmt.Errorf("s3 vfs profile %q: %w", profile, ErrInvalidProfile)
	}
	bucket := strings.Trim(strings.TrimSpace(cfg.Bucket), "/")
	if bucket == "" {
		return nil, fmt.Errorf("s3 vfs: bucket is required: %w", ErrInvalidPath)
	}
	if strings.ContainsAny(bucket, "/\\@:?# \t\r\n") {
		return nil, fmt.Errorf("s3 vfs: invalid bucket %q: %w", bucket, ErrInvalidPath)
	}
	rawEndpoint := strings.TrimSpace(cfg.Endpoint)
	if rawEndpoint == "" {
		return nil, fmt.Errorf("s3 vfs: endpoint is required: %w", ErrUnsupportedScheme)
	}
	if !strings.Contains(rawEndpoint, "://") {
		rawEndpoint = schemeHTTPS + "://" + rawEndpoint
	}
	parsed, err := url.Parse(strings.TrimRight(rawEndpoint, "/"))
	if err != nil || (parsed.Scheme != schemeHTTP && parsed.Scheme != schemeHTTPS) || parsed.Host == "" {
		return nil, fmt.Errorf("s3 vfs endpoint %q: %w", cfg.Endpoint, ErrUnsupportedScheme)
	}
	prefix, err := cleanPathAllowEmpty(cfg.Prefix)
	if err != nil {
		return nil, fmt.Errorf("s3 vfs prefix: %w", err)
	}
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = defaultS3Region
	}
	client := cfg.HTTPClient
	if client == nil {
		client = newDefaultStreamingHTTPClient()
	}
	multipartThreshold := cfg.MultipartThreshold
	if multipartThreshold <= 0 {
		multipartThreshold = s3DefaultMultipartThreshold
	}
	multipartPartSize := cfg.MultipartPartSize
	if multipartPartSize <= 0 {
		multipartPartSize = s3DefaultMultipartPartSize
	}
	return &S3{
		client:             client,
		endpointURL:        parsed,
		profile:            profile,
		bucket:             bucket,
		prefix:             prefix,
		region:             region,
		accessKeyID:        cfg.AccessKeyID,
		secretAccessKey:    cfg.SecretAccessKey,
		multipartThreshold: multipartThreshold,
		multipartPartSize:  multipartPartSize,
		pathStyle:          cfg.PathStyle,
	}, nil
}

func (s *S3) objectKey(relPath string) (string, error) {
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return "", err
	}
	if s.prefix == "" {
		return cleaned, nil
	}
	return s.prefix + "/" + cleaned, nil
}

func (s *S3) listPrefix(prefix string) (string, error) {
	cleaned, err := cleanPathAllowEmpty(prefix)
	if err != nil {
		return "", err
	}
	if s.prefix == "" {
		return cleaned, nil
	}
	if cleaned == "" {
		return s.prefix + "/", nil
	}
	return s.prefix + "/" + cleaned, nil
}

func (s *S3) buildURL(objectKey string, query url.Values) (string, string) {
	u := *s.endpointURL
	basePath := strings.TrimRight(u.Path, "/")
	rawBasePath := strings.TrimRight(u.EscapedPath(), "/")
	if s.pathStyle {
		if objectKey == "" {
			u.Path = basePath + "/" + s.bucket
			u.RawPath = rawBasePath + "/" + awsPercentEncode(s.bucket)
		} else {
			u.Path = basePath + "/" + s.bucket + "/" + objectKey
			u.RawPath = rawBasePath + "/" + awsPercentEncode(s.bucket) + "/" + encodeS3Path(objectKey)
		}
	} else {
		u.Host = s.bucket + "." + u.Host
		if objectKey == "" {
			u.Path = basePath + "/"
			u.RawPath = rawBasePath + "/"
		} else {
			u.Path = basePath + "/" + objectKey
			u.RawPath = rawBasePath + "/" + encodeS3Path(objectKey)
		}
	}
	if len(query) > 0 {
		u.RawQuery = encodeCanonicalQuery(query)
	}
	return u.String(), u.Host
}

func encodeS3Path(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = awsPercentEncode(seg)
	}
	return strings.Join(parts, "/")
}

// Open opens an object from S3/MinIO via signed GET.
func (s *S3) Open(ctx context.Context, relPath string) (io.ReadCloser, FileInfo, error) {
	key, err := s.objectKey(relPath)
	if err != nil {
		return nil, FileInfo{}, err
	}
	cleaned, cleanErr := CleanPath(relPath)
	if cleanErr != nil {
		return nil, FileInfo{}, cleanErr
	}
	target, hostHeader := s.buildURL(key, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("s3 open request: %w", err)
	}
	s.signRequest(req, hostHeader, s3EmptyPayloadHash, time.Now().UTC())
	resp, err := s.client.Do(req) //nolint:gosec // target derived from validated S3Config endpoint and CleanPath
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("s3 open %q: %w", key, redactTransportErr(err))
	}
	if resp.StatusCode >= 300 {
		msg := readBoundedErrorBody(resp.Body)
		_ = resp.Body.Close()
		return nil, FileInfo{}, mapHTTPStatusError("s3 open", cleaned, resp.StatusCode, msg)
	}
	return resp.Body, FileInfo{
		ModTime:     parseHTTPModTime(resp.Header.Get(headerLastModified)),
		Path:        cleaned,
		ETag:        strings.Trim(resp.Header.Get(headerETag), "\""),
		ContentType: resp.Header.Get(headerContentType),
		Size:        resp.ContentLength,
	}, nil
}

// OpenRange streams a byte range [offset, offset+length) from S3/MinIO via signed HTTP Range GET.
func (s *S3) OpenRange(ctx context.Context, relPath string, offset, length int64) (io.ReadCloser, FileInfo, error) {
	return s.OpenRangeWithOptions(ctx, relPath, offset, length, nil)
}

// OpenRangeWithOptions streams a byte range [offset, offset+length) from S3/MinIO with optional If-Match precondition.
func (s *S3) OpenRangeWithOptions(
	ctx context.Context,
	relPath string,
	offset, length int64,
	opts *RangeOptions,
) (io.ReadCloser, FileInfo, error) {
	cleaned, err := validateRangeArgs(relPath, offset, length)
	if err != nil {
		return nil, FileInfo{}, err
	}
	key, err := s.objectKey(cleaned)
	if err != nil {
		return nil, FileInfo{}, err
	}
	target, hostHeader := s.buildURL(key, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("s3 open range request: %w", err)
	}
	req.Header.Set(headerRange, buildHTTPByteRangeHeader(offset, length))
	if opts != nil && opts.IfMatch != "" {
		if hdr := formatIfMatchHeader(opts.IfMatch); hdr != "" {
			req.Header.Set(headerIfMatch, hdr)
		}
	}
	s.signRequest(req, hostHeader, s3EmptyPayloadHash, time.Now().UTC())
	resp, err := s.client.Do(req) //nolint:gosec // target derived from validated S3Config endpoint and CleanPath
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("s3 open range %q: %w", key, redactTransportErr(err))
	}
	info := FileInfo{
		ModTime:     parseHTTPModTime(resp.Header.Get(headerLastModified)),
		Path:        cleaned,
		ETag:        strings.Trim(resp.Header.Get(headerETag), "\""),
		ContentType: resp.Header.Get(headerContentType),
	}
	rc, valErr := validatePartialHTTPResponse("s3 open range", cleaned, resp, offset, length, &info)
	if valErr != nil {
		return nil, FileInfo{}, valErr
	}
	return rc, info, nil
}

// Put uploads an object to S3/MinIO using AWS SigV4 when credentials are configured.
// Objects at or above MultipartThreshold (default 5 GiB) or unknown-length streams
// exceeding one multipart part automatically stream via S3 Multipart Upload in a single pass.
func (s *S3) Put(ctx context.Context, relPath string, r io.Reader, opts *PutOptions) (FileInfo, error) {
	if r == nil {
		return FileInfo{}, fmt.Errorf("s3 put %q: nil reader", relPath)
	}
	key, err := s.objectKey(relPath)
	if err != nil {
		return FileInfo{}, err
	}
	cleaned, cleanErr := CleanPath(relPath)
	if cleanErr != nil {
		return FileInfo{}, cleanErr
	}

	contentType := mimeOctetStream
	var knownLen int64 = -1
	if opts != nil {
		if opts.ContentType != "" {
			contentType = opts.ContentType
		}
		if opts.ContentLength > 0 {
			knownLen = opts.ContentLength
		}
	}

	var isSeeker bool
	if rs, ok := r.(io.ReadSeeker); ok {
		isSeeker = true
		if knownLen < 0 {
			cur, curErr := rs.Seek(0, io.SeekCurrent)
			if curErr != nil {
				return FileInfo{}, fmt.Errorf("s3 seek payload %q: %w", cleaned, curErr)
			}
			end, endErr := rs.Seek(0, io.SeekEnd)
			if endErr != nil {
				return FileInfo{}, fmt.Errorf("s3 seek end payload %q: %w", cleaned, endErr)
			}
			if _, rewErr := rs.Seek(cur, io.SeekStart); rewErr != nil {
				return FileInfo{}, fmt.Errorf("s3 rewind payload %q: %w", cleaned, rewErr)
			}
			if end >= cur {
				knownLen = end - cur
			}
		}
	}

	threshold := s.multipartThreshold
	if threshold <= 0 {
		threshold = s3DefaultMultipartThreshold
	}
	partSize := s.multipartPartSize
	if partSize <= 0 {
		partSize = s3DefaultMultipartPartSize
	}

	// Known size >= multipart threshold: stream directly via S3 Multipart Upload (single pass).
	if knownLen >= threshold {
		if knownLen > partSize*s3MaxMultipartParts {
			return FileInfo{}, fmt.Errorf("s3 multipart %q size %d exceeds max %d parts of %d bytes", cleaned, knownLen, s3MaxMultipartParts, partSize)
		}
		return s.putMultipart(ctx, key, cleaned, contentType, nil, r, partSize)
	}

	// Unknown-length stream: read up to one part (capped at threshold) to decide single PUT vs multipart.
	if knownLen < 0 {
		probeSize := partSize
		if threshold < probeSize {
			probeSize = threshold
		}
		buf := make([]byte, probeSize)
		n, readErr := io.ReadFull(r, buf)
		switch {
		case readErr == nil:
			// Filled probe buffer; peek 1 byte with io.ReadFull so (0, nil) never falsely signals EOF.
			var extra [1]byte
			en, extraErr := io.ReadFull(r, extra[:])
			if errors.Is(extraErr, io.EOF) {
				if int64(n) >= threshold {
					return s.putMultipart(ctx, key, cleaned, contentType, buf[:n], bytes.NewReader(nil), partSize)
				}
				sum := sha256.Sum256(buf[:n])
				return s.putSingle(ctx, key, cleaned, contentType, bytes.NewReader(buf[:n]), int64(n), hex.EncodeToString(sum[:]))
			}
			if extraErr != nil && !errors.Is(extraErr, io.ErrUnexpectedEOF) {
				return FileInfo{}, fmt.Errorf("s3 put read %q: %w", cleaned, extraErr)
			}
			tail := io.MultiReader(bytes.NewReader(extra[:en]), r)
			return s.putMultipart(ctx, key, cleaned, contentType, buf[:n], tail, partSize)
		case errors.Is(readErr, io.EOF), errors.Is(readErr, io.ErrUnexpectedEOF):
			if n == 0 {
				return s.putSingle(ctx, key, cleaned, contentType, http.NoBody, 0, s3EmptyPayloadHash)
			}
			sum := sha256.Sum256(buf[:n])
			return s.putSingle(ctx, key, cleaned, contentType, bytes.NewReader(buf[:n]), int64(n), hex.EncodeToString(sum[:]))
		default:
			return FileInfo{}, fmt.Errorf("s3 put read %q: %w", cleaned, readErr)
		}
	}

	// Known size < threshold: single PUT in one read pass.
	if knownLen == 0 {
		return s.putSingle(ctx, key, cleaned, contentType, http.NoBody, 0, s3EmptyPayloadHash)
	}
	if isSeeker && knownLen <= s3SinglePassHashLimit {
		buf := make([]byte, knownLen)
		if _, readErr := io.ReadFull(r, buf); readErr != nil {
			return FileInfo{}, fmt.Errorf("s3 put read payload %q: %w", cleaned, readErr)
		}
		sum := sha256.Sum256(buf)
		return s.putSingle(ctx, key, cleaned, contentType, bytes.NewReader(buf), knownLen, hex.EncodeToString(sum[:]))
	}
	return s.putSingle(ctx, key, cleaned, contentType, r, knownLen, s3UnsignedPayload)
}

func (s *S3) putSingle(
	ctx context.Context,
	key, cleaned, contentType string,
	body io.Reader,
	contentLen int64,
	payloadHash string,
) (FileInfo, error) {
	target, hostHeader := s.buildURL(key, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, body)
	if err != nil {
		return FileInfo{}, fmt.Errorf("s3 put request: %w", err)
	}
	req.Header.Set(headerContentType, contentType)
	if contentLen >= 0 {
		req.ContentLength = contentLen
		if contentLen == 0 {
			req.Body = http.NoBody
		}
	}
	s.signRequest(req, hostHeader, payloadHash, time.Now().UTC())
	resp, err := s.client.Do(req) //nolint:gosec // target derived from validated S3Config endpoint and CleanPath
	if err != nil {
		return FileInfo{}, fmt.Errorf("s3 put %q: %w", key, redactTransportErr(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		msg := readBoundedErrorBody(resp.Body)
		return FileInfo{}, mapHTTPStatusError("s3 put", cleaned, resp.StatusCode, msg)
	}
	info := FileInfo{
		ModTime:     time.Now().UTC(),
		Path:        cleaned,
		ETag:        strings.Trim(resp.Header.Get(headerETag), "\""),
		ContentType: contentType,
	}
	if contentLen >= 0 {
		info.Size = contentLen
	}
	return info, nil
}

type s3InitiateMultipartResult struct {
	UploadID string `xml:"UploadId"`
}

type s3CompletedPart struct {
	ETag       string `xml:"ETag"`
	PartNumber int    `xml:"PartNumber"`
}

type s3CompleteMultipartUpload struct {
	XMLName xml.Name          `xml:"CompleteMultipartUpload"`
	Parts   []s3CompletedPart `xml:"Part"`
}

type s3CompleteMultipartResult struct {
	XMLName xml.Name `xml:"CompleteMultipartUploadResult"`
	ETag    string   `xml:"ETag"`
}

type s3XMLError struct {
	XMLName xml.Name `xml:"Error"`
	Code    string   `xml:"Code"`
	Message string   `xml:"Message"`
}

func (s *S3) putMultipart(
	ctx context.Context,
	key, cleaned, contentType string,
	firstPart []byte,
	rest io.Reader,
	partSize int64,
) (FileInfo, error) {
	uploadID, err := s.initiateMultipartUpload(ctx, key, cleaned, contentType)
	if err != nil {
		return FileInfo{}, err
	}
	completed := false
	defer func() {
		if !completed {
			s.abortMultipartUpload(context.WithoutCancel(ctx), key, uploadID)
		}
	}()

	var (
		parts      []s3CompletedPart
		totalBytes int64
		partNum    int
	)
	uploadChunk := func(chunk []byte) error {
		partNum++
		if partNum > s3MaxMultipartParts {
			return fmt.Errorf("s3 multipart %q exceeded max %d parts", cleaned, s3MaxMultipartParts)
		}
		etag, upErr := s.uploadMultipartPart(ctx, key, cleaned, uploadID, partNum, chunk)
		if upErr != nil {
			return upErr
		}
		parts = append(parts, s3CompletedPart{
			PartNumber: partNum,
			ETag:       etag,
		})
		totalBytes += int64(len(chunk))
		return nil
	}

	var buf []byte
	if len(firstPart) > 0 {
		if upErr := uploadChunk(firstPart); upErr != nil {
			return FileInfo{}, upErr
		}
		if int64(cap(firstPart)) >= partSize {
			buf = firstPart[:partSize]
		}
		firstPart = nil
	}
	if buf == nil {
		buf = make([]byte, partSize)
	}
	for {
		n, readErr := io.ReadFull(rest, buf)
		if n > 0 {
			if upErr := uploadChunk(buf[:n]); upErr != nil {
				return FileInfo{}, upErr
			}
		}
		if readErr == nil {
			continue
		}
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			break
		}
		return FileInfo{}, fmt.Errorf("s3 multipart read %q: %w", cleaned, readErr)
	}

	if len(parts) == 0 {
		return FileInfo{}, fmt.Errorf("s3 multipart %q: empty stream", cleaned)
	}

	finalETag, err := s.completeMultipartUpload(ctx, key, cleaned, uploadID, parts)
	if err != nil {
		return FileInfo{}, err
	}
	completed = true
	return FileInfo{
		ModTime:     time.Now().UTC(),
		Path:        cleaned,
		ETag:        finalETag,
		ContentType: contentType,
		Size:        totalBytes,
	}, nil
}

func (s *S3) initiateMultipartUpload(ctx context.Context, key, cleaned, contentType string) (string, error) {
	q := url.Values{}
	q.Set("uploads", "")
	target, hostHeader := s.buildURL(key, q)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, http.NoBody)
	if err != nil {
		return "", fmt.Errorf("s3 multipart init request: %w", err)
	}
	req.Header.Set(headerContentType, contentType)
	s.signRequest(req, hostHeader, s3EmptyPayloadHash, time.Now().UTC())
	resp, err := s.client.Do(req) //nolint:gosec // target derived from validated S3Config endpoint and CleanPath
	if err != nil {
		return "", fmt.Errorf("s3 multipart init %q: %w", key, redactTransportErr(err))
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, s3MaxListReadLimit))
	_ = resp.Body.Close()
	if readErr != nil {
		return "", fmt.Errorf("s3 multipart init read: %w", readErr)
	}
	if resp.StatusCode >= 300 {
		return "", mapHTTPStatusError("s3 multipart init", cleaned, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var parsed s3InitiateMultipartResult
	if xmlErr := xml.Unmarshal(raw, &parsed); xmlErr != nil {
		return "", fmt.Errorf("s3 multipart init parse xml: %w", xmlErr)
	}
	if strings.TrimSpace(parsed.UploadID) == "" {
		return "", fmt.Errorf("s3 multipart init %q: empty UploadId", cleaned)
	}
	return parsed.UploadID, nil
}

func (s *S3) uploadMultipartPart(
	ctx context.Context,
	key, cleaned, uploadID string,
	partNumber int,
	data []byte,
) (string, error) {
	q := url.Values{}
	q.Set("partNumber", strconv.Itoa(partNumber))
	q.Set("uploadId", uploadID)
	target, hostHeader := s.buildURL(key, q)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("s3 multipart part %d request: %w", partNumber, err)
	}
	req.ContentLength = int64(len(data))
	sum := sha256.Sum256(data)
	s.signRequest(req, hostHeader, hex.EncodeToString(sum[:]), time.Now().UTC())
	resp, err := s.client.Do(req) //nolint:gosec // target derived from validated S3Config endpoint and CleanPath
	if err != nil {
		return "", fmt.Errorf("s3 multipart part %d %q: %w", partNumber, key, redactTransportErr(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		msg := readBoundedErrorBody(resp.Body)
		return "", mapHTTPStatusError(fmt.Sprintf("s3 multipart part %d", partNumber), cleaned, resp.StatusCode, msg)
	}
	etag := strings.TrimSpace(resp.Header.Get(headerETag))
	if etag == "" {
		return "", fmt.Errorf("s3 multipart part %d %q: missing ETag header", partNumber, cleaned)
	}
	return etag, nil
}

func (s *S3) completeMultipartUpload(
	ctx context.Context,
	key, cleaned, uploadID string,
	parts []s3CompletedPart,
) (string, error) {
	payload, err := xml.Marshal(s3CompleteMultipartUpload{Parts: parts})
	if err != nil {
		return "", fmt.Errorf("s3 multipart complete marshal: %w", err)
	}
	q := url.Values{}
	q.Set("uploadId", uploadID)
	target, hostHeader := s.buildURL(key, q)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(payload))
	if err != nil {
		return "", fmt.Errorf("s3 multipart complete request: %w", err)
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set(headerContentType, "application/xml")
	sum := sha256.Sum256(payload)
	s.signRequest(req, hostHeader, hex.EncodeToString(sum[:]), time.Now().UTC())
	resp, err := s.client.Do(req) //nolint:gosec // target derived from validated S3Config endpoint and CleanPath
	if err != nil {
		return "", fmt.Errorf("s3 multipart complete %q: %w", key, redactTransportErr(err))
	}
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, s3MaxListReadLimit))
	_ = resp.Body.Close()
	if readErr != nil {
		return "", fmt.Errorf("s3 multipart complete read: %w", readErr)
	}
	if resp.StatusCode >= 300 {
		return "", mapHTTPStatusError("s3 multipart complete", cleaned, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if len(raw) > 0 {
		var xmlErrBody s3XMLError
		if xml.Unmarshal(raw, &xmlErrBody) == nil && xmlErrBody.XMLName.Local == "Error" {
			return "", fmt.Errorf("s3 multipart complete %q failed (%s): %s", cleaned, xmlErrBody.Code, strings.TrimSpace(xmlErrBody.Message))
		}
		var parsed s3CompleteMultipartResult
		if unmarshalErr := xml.Unmarshal(raw, &parsed); unmarshalErr != nil {
			return "", fmt.Errorf("s3 multipart complete %q invalid xml: %w", cleaned, unmarshalErr)
		}
		if parsed.ETag != "" {
			return strings.Trim(parsed.ETag, "\""), nil
		}
	}
	if hdrETag := strings.Trim(resp.Header.Get(headerETag), "\""); hdrETag != "" {
		return hdrETag, nil
	}
	return "", fmt.Errorf("s3 multipart complete %q: missing ETag in response", cleaned)
}

func (s *S3) abortMultipartUpload(ctx context.Context, key, uploadID string) {
	abortCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	q := url.Values{}
	q.Set("uploadId", uploadID)
	target, hostHeader := s.buildURL(key, q)
	req, err := http.NewRequestWithContext(abortCtx, http.MethodDelete, target, http.NoBody)
	if err != nil {
		return
	}
	s.signRequest(req, hostHeader, s3EmptyPayloadHash, time.Now().UTC())
	resp, err := s.client.Do(req) //nolint:gosec // target derived from validated S3Config endpoint
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, defaultErrBodyPreview))
	_ = resp.Body.Close()
}

// Stat checks metadata of a single object via signed HEAD.
func (s *S3) Stat(ctx context.Context, relPath string) (FileInfo, error) {
	key, err := s.objectKey(relPath)
	if err != nil {
		return FileInfo{}, err
	}
	cleaned, cleanErr := CleanPath(relPath)
	if cleanErr != nil {
		return FileInfo{}, cleanErr
	}
	target, hostHeader := s.buildURL(key, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, http.NoBody)
	if err != nil {
		return FileInfo{}, fmt.Errorf("s3 stat request: %w", err)
	}
	s.signRequest(req, hostHeader, s3EmptyPayloadHash, time.Now().UTC())
	resp, err := s.client.Do(req) //nolint:gosec // target derived from validated S3Config endpoint and CleanPath
	if err != nil {
		return FileInfo{}, fmt.Errorf("s3 stat %q: %w", key, redactTransportErr(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return FileInfo{}, mapHTTPStatusError("s3 stat", cleaned, resp.StatusCode, "")
	}
	size := resp.ContentLength
	if size < 0 {
		if rawLen := resp.Header.Get(headerContentLength); rawLen != "" {
			if parsed, convErr := strconv.ParseInt(rawLen, 10, 64); convErr == nil {
				size = parsed
			}
		}
	}
	return FileInfo{
		ModTime:     parseHTTPModTime(resp.Header.Get(headerLastModified)),
		Path:        cleaned,
		ETag:        strings.Trim(resp.Header.Get(headerETag), "\""),
		ContentType: resp.Header.Get(headerContentType),
		Size:        size,
	}, nil
}

type listBucketResultV2 struct {
	NextContinuationToken string          `xml:"NextContinuationToken"`
	Contents              []listObjectXML `xml:"Contents"`
	IsTruncated           bool            `xml:"IsTruncated"`
}

type listObjectXML struct {
	LastModified string `xml:"LastModified"`
	Key          string `xml:"Key"`
	ETag         string `xml:"ETag"`
	Size         int64  `xml:"Size"`
}

// List enumerates objects matching the given relative prefix using S3 ListObjectsV2.
func (s *S3) List(ctx context.Context, prefix string) ([]FileInfo, error) {
	fullPrefix, err := s.listPrefix(prefix)
	if err != nil {
		return nil, err
	}
	var out []FileInfo
	token := ""
	for {
		q := url.Values{}
		q.Set(listType2QueryKey, listType2QueryValue)
		if fullPrefix != "" {
			q.Set("prefix", fullPrefix)
		}
		if token != "" {
			q.Set("continuation-token", token)
		}
		target, hostHeader := s.buildURL("", q)
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
		if reqErr != nil {
			return nil, fmt.Errorf("s3 list request: %w", reqErr)
		}
		s.signRequest(req, hostHeader, s3EmptyPayloadHash, time.Now().UTC())
		resp, doErr := s.client.Do(req) //nolint:gosec // target derived from validated S3Config endpoint
		if doErr != nil {
			return nil, fmt.Errorf("s3 list %q: %w", fullPrefix, redactTransportErr(doErr))
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, s3MaxListReadLimit))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("s3 list read: %w", readErr)
		}
		if resp.StatusCode >= 300 {
			return nil, mapHTTPStatusError("s3 list", prefix, resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		var parsed listBucketResultV2
		if xmlErr := xml.Unmarshal(raw, &parsed); xmlErr != nil {
			return nil, fmt.Errorf("s3 list parse xml: %w", xmlErr)
		}
		for _, obj := range parsed.Contents {
			rel := obj.Key
			if s.prefix != "" {
				rel = strings.TrimPrefix(rel, s.prefix+"/")
			}
			rel = strings.TrimLeft(rel, "/")
			if rel == "" {
				continue
			}
			var modTime time.Time
			if obj.LastModified != "" {
				if parsedTime, parseErr := time.Parse(time.RFC3339, obj.LastModified); parseErr == nil {
					modTime = parsedTime
				}
			}
			out = append(out, FileInfo{
				ModTime: modTime.UTC(),
				Path:    rel,
				ETag:    strings.Trim(obj.ETag, "\""),
				Size:    obj.Size,
			})
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			break
		}
		token = parsed.NextContinuationToken
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path < out[j].Path
	})
	return out, nil
}

// Delete removes an object from S3/MinIO via signed DELETE.
func (s *S3) Delete(ctx context.Context, relPath string) error {
	key, err := s.objectKey(relPath)
	if err != nil {
		return err
	}
	cleaned, cleanErr := CleanPath(relPath)
	if cleanErr != nil {
		return cleanErr
	}
	target, hostHeader := s.buildURL(key, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, http.NoBody)
	if err != nil {
		return fmt.Errorf("s3 delete request: %w", err)
	}
	s.signRequest(req, hostHeader, s3EmptyPayloadHash, time.Now().UTC())
	resp, err := s.client.Do(req) //nolint:gosec // target derived from validated S3Config endpoint and CleanPath
	if err != nil {
		return fmt.Errorf("s3 delete %q: %w", key, redactTransportErr(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		msg := readBoundedErrorBody(resp.Body)
		return mapHTTPStatusError("s3 delete", cleaned, resp.StatusCode, msg)
	}
	return nil
}

// URI returns the canonical s3://[@profile/]bucket/[prefix/]relPath URI.
func (s *S3) URI(relPath string) string {
	base := schemeS3Prefix
	if s.profile != "" {
		base = schemeS3Prefix + "@" + s.profile + "/"
	}
	key, err := s.objectKey(relPath)
	if err != nil {
		if s.prefix == "" {
			return base + s.bucket
		}
		return base + s.bucket + "/" + s.prefix
	}
	return base + s.bucket + "/" + key
}

func (s *S3) signRequest(req *http.Request, hostHeader, payloadHash string, now time.Time) {
	if s.accessKeyID == "" || s.secretAccessKey == "" {
		return
	}
	amzDate := now.UTC().Format(s3AmzDateFormat)
	dateStamp := now.UTC().Format(s3AmzDateStampFmt)
	req.Host = hostHeader
	req.Header.Set(s3HeaderAmzDate, amzDate)
	req.Header.Set(s3HeaderAmzSHA256, payloadHash)

	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n",
		strings.ToLower(hostHeader), payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"
	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalQuery := req.URL.RawQuery
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := strings.Join([]string{dateStamp, s.region, s3ServiceName, "aws4_request"}, "/")
	sum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		s3SigV4Algorithm,
		amzDate,
		scope,
		hex.EncodeToString(sum[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.secretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.region)
	kService := hmacSHA256(kRegion, s3ServiceName)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s3SigV4Algorithm, s.accessKeyID, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func encodeCanonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		encK := awsPercentEncode(k)
		for _, v := range vals {
			parts = append(parts, encK+"="+awsPercentEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsPercentEncode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
