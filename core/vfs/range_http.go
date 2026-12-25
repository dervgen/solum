package vfs

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
)

const (
	headerRange        = "Range"
	headerContentRange = "Content-Range"
	headerIfMatch      = "If-Match"
)

func formatIfMatchHeader(etag string) string {
	trimmed := strings.TrimSpace(etag)
	if trimmed == "" {
		return ""
	}
	if trimmed == "*" || strings.HasPrefix(trimmed, "W/\"") || (strings.HasPrefix(trimmed, "\"") && strings.HasSuffix(trimmed, "\"")) {
		return trimmed
	}
	return `"` + trimmed + `"`
}

type limitedReadCloser struct {
	reader io.Reader
	closer io.Closer
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	return l.reader.Read(p)
}

func (l *limitedReadCloser) Close() error {
	if l.closer == nil {
		return nil
	}
	return l.closer.Close()
}

func buildHTTPByteRangeHeader(offset, length int64) string {
	var end int64
	if length-1 > math.MaxInt64-offset {
		end = math.MaxInt64
	} else {
		end = offset + length - 1
	}
	return "bytes=" + strconv.FormatInt(offset, 10) + "-" + strconv.FormatInt(end, 10)
}

func parseContentRangeHeader(raw string) (start, end, total int64, err error) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(trimmed), "bytes ") {
		return 0, 0, -1, fmt.Errorf("invalid Content-Range prefix %q", raw)
	}
	rest := strings.TrimSpace(trimmed[len("bytes "):])
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash == len(rest)-1 {
		return 0, 0, -1, fmt.Errorf("invalid Content-Range layout %q", raw)
	}
	spanPart := strings.TrimSpace(rest[:slash])
	totalPart := strings.TrimSpace(rest[slash+1:])

	dash := strings.IndexByte(spanPart, '-')
	if dash <= 0 || dash == len(spanPart)-1 {
		return 0, 0, -1, fmt.Errorf("invalid Content-Range span %q", raw)
	}
	start, err = strconv.ParseInt(strings.TrimSpace(spanPart[:dash]), 10, 64)
	if err != nil || start < 0 {
		return 0, 0, -1, fmt.Errorf("invalid Content-Range start %q", raw)
	}
	end, err = strconv.ParseInt(strings.TrimSpace(spanPart[dash+1:]), 10, 64)
	if err != nil || end < start {
		return 0, 0, -1, fmt.Errorf("invalid Content-Range end %q", raw)
	}
	if totalPart == "*" {
		return start, end, -1, nil
	}
	total, err = strconv.ParseInt(totalPart, 10, 64)
	if err != nil || total <= end {
		return 0, 0, -1, fmt.Errorf("invalid Content-Range total %q", raw)
	}
	return start, end, total, nil
}

// validatePartialHTTPResponse enforces strict HTTP 206 Partial Content semantics.
// Servers that ignore the Range header by replying 200 OK are rejected immediately
// to prevent silent full-object transfers (NEG-151-02).
func validatePartialHTTPResponse(
	op, target string,
	resp *http.Response,
	reqOffset, reqLength int64,
	info *FileInfo,
) (io.ReadCloser, error) {
	switch resp.StatusCode {
	case http.StatusPartialContent:
	case http.StatusOK:
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s %q returned 200 OK instead of 206 Partial Content: %w",
			op, target, ErrUnsupportedScheme)
	case http.StatusRequestedRangeNotSatisfiable:
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s %q range [%d, +%d) unsatisfiable: %w",
			op, target, reqOffset, reqLength, ErrInvalidPath)
	case http.StatusPreconditionFailed:
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s %q precondition failed: %w",
			op, target, ErrPreconditionFailed)
	default:
		msg := readBoundedErrorBody(resp.Body)
		_ = resp.Body.Close()
		return nil, mapHTTPStatusError(op, target, resp.StatusCode, msg)
	}

	rawCR := strings.TrimSpace(resp.Header.Get(headerContentRange))
	if rawCR == "" {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s %q missing Content-Range on 206 Partial Content: %w",
			op, target, ErrInvalidPath)
	}
	start, end, total, parseErr := parseContentRangeHeader(rawCR)
	if parseErr != nil {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s %q malformed Content-Range: %w", op, target, parseErr)
	}
	if start != reqOffset {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s %q Content-Range start %d != requested %d: %w",
			op, target, start, reqOffset, ErrInvalidPath)
	}
	if total >= 0 && info != nil {
		info.Size = total
	}
	var spanLen int64
	diff := end - start
	if diff == math.MaxInt64 {
		spanLen = math.MaxInt64
	} else {
		spanLen = diff + 1
	}
	readCap := reqLength
	if spanLen < readCap {
		readCap = spanLen
	}
	if resp.ContentLength >= 0 && resp.ContentLength < readCap {
		readCap = resp.ContentLength
	}
	if info != nil && info.Size <= 0 && resp.ContentLength > 0 && reqOffset <= math.MaxInt64-resp.ContentLength {
		info.Size = reqOffset + resp.ContentLength
	}

	return &limitedReadCloser{
		reader: io.LimitReader(resp.Body, readCap),
		closer: resp.Body,
	}, nil
}
