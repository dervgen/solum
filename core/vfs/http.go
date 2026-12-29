package vfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/solum/core/netguard"
)

const (
	defaultHTTPTimeout           = 5 * time.Minute
	defaultResponseHeaderTimeout = 60 * time.Second
	defaultErrBodyPreview        = 1 << 20
	headerContentType            = "Content-Type"
	headerContentLength          = "Content-Length"
	headerETag                   = "ETag"
	headerLastModified           = "Last-Modified"
	mimeOctetStream              = "application/octet-stream"
)

// newDefaultStreamingHTTPClient builds an HTTP client with bounded response-header wait,
// no whole-body Timeout so multi-GB streaming reads/uploads rely on caller ctx deadlines,
// and netguard dial/redirect enforcement to block cloud metadata SSRF while permitting
// private/loopback storage endpoints.
func newDefaultStreamingHTTPClient() *http.Client {
	policy := netguard.Policy{AllowPrivate: true}
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          32,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		}
	}
	tr.Proxy = nil
	tr.ResponseHeaderTimeout = defaultResponseHeaderTimeout
	tr.DialContext = netguard.SafeDialContext(&net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}, policy)
	return &http.Client{
		Transport:     tr,
		CheckRedirect: netguard.CheckRedirect(policy),
	}
}

// HTTP implements FS against a base HTTP(S) endpoint using GET/PUT/HEAD/DELETE.
type HTTP struct {
	client  *http.Client
	baseURL string
}

// RedactURL strips query strings, fragments, and embedded userinfo from a URL
// before including it in logs or error chains so presigned credentials never leak.
func RedactURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		sanitized := trimmed
		if idx := strings.IndexAny(sanitized, "?#"); idx >= 0 {
			sanitized = sanitized[:idx]
		}
		if schemeIdx := strings.Index(sanitized, "://"); schemeIdx >= 0 {
			rest := sanitized[schemeIdx+3:]
			slashIdx := strings.IndexByte(rest, '/')
			authority := rest
			tail := ""
			if slashIdx >= 0 {
				authority = rest[:slashIdx]
				tail = rest[slashIdx:]
			}
			if atIdx := strings.LastIndexByte(authority, '@'); atIdx >= 0 {
				sanitized = sanitized[:schemeIdx+3] + authority[atIdx+1:] + tail
			}
		}
		return sanitized
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.ForceQuery = false
	parsed.Fragment = ""
	return parsed.String()
}

func redactTransportErr(err error) error {
	if err == nil {
		return nil
	}
	var uErr *url.Error
	if errors.As(err, &uErr) {
		return &url.Error{
			Op:  uErr.Op,
			URL: RedactURL(uErr.URL),
			Err: redactTransportErr(uErr.Err),
		}
	}
	return err
}

// NewHTTP constructs an HTTP FS backed by the given base URL and HTTP client.
func NewHTTP(baseURL string, client *http.Client) (*HTTP, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != schemeHTTP && parsed.Scheme != schemeHTTPS) || parsed.Host == "" {
		return nil, fmt.Errorf("http vfs url %q: %w", RedactURL(baseURL), ErrUnsupportedScheme)
	}
	if client == nil {
		client = newDefaultStreamingHTTPClient()
	}
	return &HTTP{
		client:  client,
		baseURL: trimmed,
	}, nil
}

// Open streams a remote object via HTTP GET.
func (h *HTTP) Open(ctx context.Context, relPath string) (io.ReadCloser, FileInfo, error) {
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return nil, FileInfo{}, err
	}
	target := h.URI(cleaned)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("http open request: %w", err)
	}
	resp, err := h.client.Do(req) //nolint:gosec // target URL is validated in NewHTTP and relPath via CleanPath
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("http open %q: %w", RedactURL(target), redactTransportErr(err))
	}
	if resp.StatusCode >= 300 {
		msg := readBoundedErrorBody(resp.Body)
		_ = resp.Body.Close()
		return nil, FileInfo{}, mapHTTPStatusError("http open", cleaned, resp.StatusCode, msg)
	}
	info := FileInfo{
		ModTime:     parseHTTPModTime(resp.Header.Get(headerLastModified)),
		Path:        cleaned,
		ETag:        strings.Trim(resp.Header.Get(headerETag), "\""),
		ContentType: resp.Header.Get(headerContentType),
		Size:        resp.ContentLength,
	}
	return resp.Body, info, nil
}

// OpenRange streams a byte range [offset, offset+length) via HTTP Range GET.
func (h *HTTP) OpenRange(ctx context.Context, relPath string, offset, length int64) (io.ReadCloser, FileInfo, error) {
	return h.OpenRangeWithOptions(ctx, relPath, offset, length, nil)
}

// OpenRangeWithOptions streams a byte range [offset, offset+length) with optional If-Match precondition.
func (h *HTTP) OpenRangeWithOptions(
	ctx context.Context,
	relPath string,
	offset, length int64,
	opts *RangeOptions,
) (io.ReadCloser, FileInfo, error) {
	cleaned, err := validateRangeArgs(relPath, offset, length)
	if err != nil {
		return nil, FileInfo{}, err
	}
	target := h.URI(cleaned)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("http open range request: %w", err)
	}
	req.Header.Set(headerRange, buildHTTPByteRangeHeader(offset, length))
	if opts != nil && opts.IfMatch != "" {
		if hdr := formatIfMatchHeader(opts.IfMatch); hdr != "" {
			req.Header.Set(headerIfMatch, hdr)
		}
	}
	resp, err := h.client.Do(req) //nolint:gosec // target URL is validated in NewHTTP and relPath via CleanPath
	if err != nil {
		return nil, FileInfo{}, fmt.Errorf("http open range %q: %w", RedactURL(target), redactTransportErr(err))
	}
	info := FileInfo{
		ModTime:     parseHTTPModTime(resp.Header.Get(headerLastModified)),
		Path:        cleaned,
		ETag:        strings.Trim(resp.Header.Get(headerETag), "\""),
		ContentType: resp.Header.Get(headerContentType),
	}
	rc, valErr := validatePartialHTTPResponse("http open range", cleaned, resp, offset, length, &info)
	if valErr != nil {
		return nil, FileInfo{}, valErr
	}
	return rc, info, nil
}

// Put uploads a payload using HTTP PUT.
func (h *HTTP) Put(ctx context.Context, relPath string, r io.Reader, opts *PutOptions) (FileInfo, error) {
	if r == nil {
		return FileInfo{}, fmt.Errorf("http put %q: nil reader", relPath)
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return FileInfo{}, err
	}
	target := h.URI(cleaned)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, r)
	if err != nil {
		return FileInfo{}, fmt.Errorf("http put request: %w", err)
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
	req.Header.Set(headerContentType, contentType)
	if contentLen > 0 {
		req.ContentLength = contentLen
	} else if req.ContentLength > 0 {
		contentLen = req.ContentLength
	}
	resp, err := h.client.Do(req) //nolint:gosec // target URL is validated in NewHTTP and relPath via CleanPath
	if err != nil {
		return FileInfo{}, fmt.Errorf("http put %q: %w", RedactURL(target), redactTransportErr(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		msg := readBoundedErrorBody(resp.Body)
		return FileInfo{}, mapHTTPStatusError("http put", cleaned, resp.StatusCode, msg)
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

// Stat queries remote object metadata via HTTP HEAD.
func (h *HTTP) Stat(ctx context.Context, relPath string) (FileInfo, error) {
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return FileInfo{}, err
	}
	target := h.URI(cleaned)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, http.NoBody)
	if err != nil {
		return FileInfo{}, fmt.Errorf("http stat request: %w", err)
	}
	resp, err := h.client.Do(req) //nolint:gosec // target URL is validated in NewHTTP and relPath via CleanPath
	if err != nil {
		return FileInfo{}, fmt.Errorf("http stat %q: %w", RedactURL(target), redactTransportErr(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		return FileInfo{}, mapHTTPStatusError("http stat", cleaned, resp.StatusCode, "")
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

// List is not supported by generic HTTP backends.
func (h *HTTP) List(_ context.Context, _ string) ([]FileInfo, error) {
	return nil, fmt.Errorf("http list: %w", ErrUnsupportedScheme)
}

// Delete removes a remote resource via HTTP DELETE.
func (h *HTTP) Delete(ctx context.Context, relPath string) error {
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return err
	}
	target := h.URI(cleaned)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, http.NoBody)
	if err != nil {
		return fmt.Errorf("http delete request: %w", err)
	}
	resp, err := h.client.Do(req) //nolint:gosec // target URL is validated in NewHTTP and relPath via CleanPath
	if err != nil {
		return fmt.Errorf("http delete %q: %w", RedactURL(target), redactTransportErr(err))
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		msg := readBoundedErrorBody(resp.Body)
		return mapHTTPStatusError("http delete", cleaned, resp.StatusCode, msg)
	}
	return nil
}

func encodeRelativePath(cleaned string) string {
	parts := strings.Split(cleaned, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

// URI returns the full HTTP(S) URL for relPath with each path segment URL-escaped.
func (h *HTTP) URI(relPath string) string {
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return h.baseURL
	}
	return h.baseURL + "/" + encodeRelativePath(cleaned)
}

func readBoundedErrorBody(r io.Reader) string {
	if r == nil {
		return ""
	}
	b, readErr := io.ReadAll(io.LimitReader(r, defaultErrBodyPreview))
	if readErr != nil && len(b) == 0 {
		return fmt.Sprintf("(read error body: %v)", readErr)
	}
	return strings.TrimSpace(string(b))
}

func parseHTTPModTime(raw string) time.Time {
	if raw == "" {
		return time.Time{}
	}
	if t, err := http.ParseTime(raw); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func mapHTTPStatusError(op, target string, status int, body string) error {
	switch status {
	case http.StatusNotFound:
		return fmt.Errorf("%s %q: %w", op, target, ErrNotFound)
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%s %q (%d): %w", op, target, status, ErrPermission)
	case http.StatusConflict:
		return fmt.Errorf("%s %q: %w", op, target, ErrAlreadyExists)
	case http.StatusPreconditionFailed:
		return fmt.Errorf("%s %q precondition failed: %w", op, target, ErrPreconditionFailed)
	default:
		if body != "" {
			return fmt.Errorf("%s %q returned status %d: %s", op, target, status, body)
		}
		return fmt.Errorf("%s %q returned status %d", op, target, status)
	}
}
