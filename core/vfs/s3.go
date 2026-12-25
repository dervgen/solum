package vfs

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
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
	defaultS3Region     = "us-east-1"
	s3UnsignedPayload   = "UNSIGNED-PAYLOAD"
	s3EmptyPayloadHash  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	s3ServiceName       = "s3"
	s3SigV4Algorithm    = "AWS4-HMAC-SHA256"
	s3HeaderAmzDate     = "X-Amz-Date"
	s3HeaderAmzSHA256   = "X-Amz-Content-Sha256"
	s3HeaderHost        = "Host"
	s3AmzDateFormat     = "20060102T150405Z"
	s3AmzDateStampFmt   = "20060102"
	s3MaxListReadLimit  = 16 << 20
	schemeS3Prefix      = "s3://"
	listType2QueryKey   = "list-type"
	listType2QueryValue = "2"
)

// S3Config configures an S3, MinIO, or COS-compatible VFS backend.
type S3Config struct {
	HTTPClient      *http.Client
	Endpoint        string
	Bucket          string
	Prefix          string
	Region          string
	AccessKeyID     string
	SecretAccessKey string
	PathStyle       bool
}

// S3 implements FS against an S3-compatible object store with pure-Go SigV4 signing.
type S3 struct {
	client          *http.Client
	endpointURL     *url.URL
	bucket          string
	prefix          string
	region          string
	accessKeyID     string
	secretAccessKey string
	pathStyle       bool
}

// NewS3 constructs a new S3 VFS backend.
func NewS3(cfg S3Config) (*S3, error) {
	bucket := strings.Trim(strings.TrimSpace(cfg.Bucket), "/")
	if bucket == "" {
		return nil, fmt.Errorf("s3 vfs: bucket is required: %w", ErrInvalidPath)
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
	return &S3{
		client:          client,
		endpointURL:     parsed,
		bucket:          bucket,
		prefix:          prefix,
		region:          region,
		accessKeyID:     cfg.AccessKeyID,
		secretAccessKey: cfg.SecretAccessKey,
		pathStyle:       cfg.PathStyle,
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
		return nil, FileInfo{}, fmt.Errorf("s3 open %q: %w", key, err)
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
		return nil, FileInfo{}, fmt.Errorf("s3 open range %q: %w", key, err)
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
	payloadHash := s3UnsignedPayload
	var seekerLen int64 = -1
	if rs, ok := r.(io.ReadSeeker); ok {
		startOffset, posErr := rs.Seek(0, io.SeekCurrent)
		if posErr != nil {
			return FileInfo{}, fmt.Errorf("s3 seek payload %q: %w", cleaned, posErr)
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, rs)
		if copyErr != nil {
			return FileInfo{}, fmt.Errorf("s3 hash payload %q: %w", cleaned, copyErr)
		}
		if _, seekErr := rs.Seek(startOffset, io.SeekStart); seekErr != nil {
			return FileInfo{}, fmt.Errorf("s3 rewind payload %q: %w", cleaned, seekErr)
		}
		payloadHash = hex.EncodeToString(h.Sum(nil))
		seekerLen = n
	}

	target, hostHeader := s.buildURL(key, nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, r)
	if err != nil {
		return FileInfo{}, fmt.Errorf("s3 put request: %w", err)
	}
	contentType := mimeOctetStream
	var contentLen int64 = -1
	if opts != nil {
		if opts.ContentType != "" {
			contentType = opts.ContentType
		}
		if opts.ContentLength > 0 {
			contentLen = opts.ContentLength
		}
	}
	if contentLen < 0 {
		switch {
		case req.ContentLength > 0:
			contentLen = req.ContentLength
		case seekerLen >= 0:
			contentLen = seekerLen
		}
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
		return FileInfo{}, fmt.Errorf("s3 put %q: %w", key, err)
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
		return FileInfo{}, fmt.Errorf("s3 stat %q: %w", key, err)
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
			return nil, fmt.Errorf("s3 list %q: %w", fullPrefix, doErr)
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
		return fmt.Errorf("s3 delete %q: %w", key, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		msg := readBoundedErrorBody(resp.Body)
		return mapHTTPStatusError("s3 delete", cleaned, resp.StatusCode, msg)
	}
	return nil
}

// URI returns the canonical s3://bucket/[prefix/]relPath URI.
func (s *S3) URI(relPath string) string {
	key, err := s.objectKey(relPath)
	if err != nil {
		if s.prefix == "" {
			return schemeS3Prefix + s.bucket
		}
		return schemeS3Prefix + s.bucket + "/" + s.prefix
	}
	return schemeS3Prefix + s.bucket + "/" + key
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
