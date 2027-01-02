package vfs

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // Google Drive API v3 md5Checksum integrity verification, not cryptographic security
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
)

// Put uploads a file into Google Drive, creating missing parent folders and choosing
// multipart (<= 8 MiB known size) or resumable (> 8 MiB or unknown size) upload.
// Local MD5 and SHA-256 are computed while streaming; if Google Drive returns an
// md5Checksum that differs from the local MD5, the corrupted remote file is deleted
// best-effort and ErrChecksumMismatch is returned.
func (g *GDrive) Put(ctx context.Context, relPath string, r io.Reader, opts *PutOptions) (FileInfo, error) {
	if r == nil {
		return FileInfo{}, fmt.Errorf("gdrive put %q: nil reader", relPath)
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return FileInfo{}, err
	}
	segs, err := g.effectiveRelSegments(cleaned)
	if err != nil {
		return FileInfo{}, err
	}
	parentID, err := g.resolveFolder(ctx, segs[:len(segs)-1], true)
	if err != nil {
		return FileInfo{}, err
	}
	fileName := segs[len(segs)-1]
	existingMatches, err := g.findChildren(ctx, parentID, fileName, false)
	if err != nil {
		return FileInfo{}, err
	}
	existingID := ""
	var duplicateIDs []string
	if len(existingMatches) > 0 {
		existingID = existingMatches[0].ID
		for i := 1; i < len(existingMatches); i++ {
			if existingMatches[i].ID != "" && existingMatches[i].ID != existingID {
				duplicateIDs = append(duplicateIDs, existingMatches[i].ID)
			}
		}
	}

	contentType := mimeOctetStream
	var contentLen int64 = -1
	if opts != nil {
		if opts.ContentType != "" {
			contentType = opts.ContentType
		}
		if opts.ContentLength >= 0 {
			contentLen = opts.ContentLength
		}
	}
	if contentLen < 0 {
		if rs, ok := r.(io.Seeker); ok {
			cur, errCur := rs.Seek(0, io.SeekCurrent)
			end, errEnd := rs.Seek(0, io.SeekEnd)
			if errCur == nil && errEnd == nil {
				if _, seekErr := rs.Seek(cur, io.SeekStart); seekErr != nil {
					return FileInfo{}, fmt.Errorf("gdrive put %q rewind reader: %w", cleaned, seekErr)
				}
				contentLen = end - cur
			}
		}
	}

	md5Hash := md5.New() //nolint:gosec // Google Drive API v3 md5Checksum integrity verification
	sha256Hash := sha256.New()
	hashingReader := io.TeeReader(r, io.MultiWriter(md5Hash, sha256Hash))

	var uploaded gdriveFileResource
	if contentLen >= 0 && contentLen <= gdriveMultipartThreshold {
		uploaded, err = g.putMultipart(ctx, parentID, existingID, fileName, contentType, hashingReader, contentLen)
	} else {
		uploaded, err = g.putResumable(ctx, parentID, existingID, fileName, contentType, hashingReader, contentLen)
	}
	if err != nil {
		return FileInfo{}, err
	}

	localMD5 := hex.EncodeToString(md5Hash.Sum(nil))
	localSHA256 := hex.EncodeToString(sha256Hash.Sum(nil))
	if uploaded.MD5Checksum != "" && !strings.EqualFold(uploaded.MD5Checksum, localMD5) {
		if uploaded.ID != "" && existingID == "" {
			if delErr := g.deleteFileByID(ctx, uploaded.ID); delErr != nil {
				slog.Warn("gdrive cleanup corrupted upload failed", "file_id", uploaded.ID, "error", delErr)
			}
		}
		return FileInfo{}, fmt.Errorf("gdrive put %q md5 mismatch (local=%s remote=%s): %w",
			cleaned, localMD5, uploaded.MD5Checksum, ErrChecksumMismatch)
	}

	// Best-effort cleanup of stale duplicate files with the same name in parentID.
	for _, dupID := range duplicateIDs {
		if delErr := g.deleteFileByID(ctx, dupID); delErr != nil {
			slog.Warn("gdrive cleanup duplicate file failed", "file_id", dupID, "error", delErr)
		}
	}

	info := toGDriveFileInfo(cleaned, &uploaded)
	info.SHA256 = localSHA256
	if info.ETag == "" {
		info.ETag = localMD5
	}
	if info.ContentType == "" {
		info.ContentType = contentType
	}
	if info.Size == 0 && contentLen > 0 {
		info.Size = contentLen
	}
	g.setCachedFile(cleaned, &uploaded)
	return info, nil
}

func (g *GDrive) putMultipart(
	ctx context.Context,
	parentID, existingID, fileName, contentType string,
	r io.Reader,
	limit int64,
) (gdriveFileResource, error) {
	var bodyBuf bytes.Buffer
	mw := multipart.NewWriter(&bodyBuf)

	metaMap := map[string]any{
		gdriveMetaKeyName: fileName,
	}
	if existingID == "" {
		metaMap["parents"] = []string{parentID}
	}
	metaBytes, err := json.Marshal(metaMap)
	if err != nil {
		return gdriveFileResource{}, fmt.Errorf("gdrive marshal metadata: %w", err)
	}

	metaHdr := make(textproto.MIMEHeader)
	metaHdr.Set(headerContentType, "application/json; charset=UTF-8")
	metaPart, err := mw.CreatePart(metaHdr)
	if err != nil {
		return gdriveFileResource{}, fmt.Errorf("gdrive multipart metadata: %w", err)
	}
	if _, writeErr := metaPart.Write(metaBytes); writeErr != nil {
		return gdriveFileResource{}, fmt.Errorf("gdrive write metadata: %w", writeErr)
	}

	mediaHdr := make(textproto.MIMEHeader)
	mediaHdr.Set(headerContentType, contentType)
	mediaPart, err := mw.CreatePart(mediaHdr)
	if err != nil {
		return gdriveFileResource{}, fmt.Errorf("gdrive multipart media: %w", err)
	}
	if _, err := io.CopyN(mediaPart, r, limit); err != nil {
		return gdriveFileResource{}, fmt.Errorf("gdrive copy media: %w", err)
	}
	if err := mw.Close(); err != nil {
		return gdriveFileResource{}, fmt.Errorf("gdrive close multipart: %w", err)
	}

	method := http.MethodPost
	endpoint := g.uploadBaseURL + "/upload/drive/v3/files?uploadType=multipart&supportsAllDrives=true&fields=" + gdriveFileFields
	if existingID != "" {
		method = http.MethodPatch
		endpoint = fmt.Sprintf("%s/upload/drive/v3/files/%s?uploadType=multipart&supportsAllDrives=true&fields=%s",
			g.uploadBaseURL, url.PathEscape(existingID), gdriveFileFields)
	}

	var out gdriveFileResource
	ct := "multipart/related; boundary=" + mw.Boundary()
	if err := g.doAuthedJSON(ctx, method, endpoint, bytes.NewReader(bodyBuf.Bytes()), ct, &out); err != nil {
		return gdriveFileResource{}, err
	}
	return out, nil
}

func parseResumableRangeEnd(rangeHdr string) (int64, bool) {
	trimmed := strings.TrimSpace(rangeHdr)
	if !strings.HasPrefix(strings.ToLower(trimmed), "bytes=") {
		return 0, false
	}
	spec := strings.TrimSpace(trimmed[len("bytes="):])
	dash := strings.IndexByte(spec, '-')
	if dash < 0 {
		return 0, false
	}
	endStr := strings.TrimSpace(spec[dash+1:])
	endVal, err := strconv.ParseInt(endStr, 10, 64)
	if err != nil || endVal < 0 {
		return 0, false
	}
	return endVal, true
}

func (g *GDrive) initResumableSession(
	ctx context.Context,
	method, initURL, fileName, contentType string,
	metaBytes []byte,
	totalSize int64,
) (string, error) {
	var lastErr error
	var refreshed bool
	for attempt := 0; attempt <= gdriveMaxRetryAttempts; attempt++ {
		tok, err := g.tokenSource.Token(ctx)
		if err != nil {
			return "", err
		}
		initReq, err := http.NewRequestWithContext(ctx, method, initURL, bytes.NewReader(metaBytes))
		if err != nil {
			return "", fmt.Errorf("gdrive resumable init req: %w", err)
		}
		initReq.Header.Set(headerAuthorization, bearerPrefix+tok)
		initReq.Header.Set(headerContentType, "application/json; charset=UTF-8")
		initReq.Header.Set("X-Upload-Content-Type", contentType)
		if totalSize >= 0 {
			initReq.Header.Set("X-Upload-Content-Length", strconv.FormatInt(totalSize, 10))
		}

		initResp, err := g.client.Do(initReq) //nolint:gosec // initURL derived from validated GDrive BaseURL
		if err != nil {
			lastErr = fmt.Errorf("gdrive resumable init: %w", redactTransportErr(err))
			if attempt < gdriveMaxRetryAttempts && ctx.Err() == nil {
				if waitErr := waitRetry(ctx, g.retryDelay(attempt, "")); waitErr != nil {
					return "", waitErr
				}
				continue
			}
			return "", lastErr
		}
		initErrBody := readBoundedErrorBody(initResp.Body)
		_ = initResp.Body.Close()
		if initResp.StatusCode >= 300 {
			if g.handleUnauthorized(initResp.StatusCode, &refreshed) {
				attempt--
				continue
			}
			lastErr = mapHTTPStatusError("gdrive resumable init", fileName, initResp.StatusCode, initErrBody)
			if attempt < gdriveMaxRetryAttempts && isRetryableGDriveStatus(initResp.StatusCode, initErrBody) {
				if waitErr := waitRetry(ctx, g.retryDelay(attempt, initResp.Header.Get("Retry-After"))); waitErr != nil {
					return "", waitErr
				}
				continue
			}
			return "", lastErr
		}
		sessionURI := initResp.Header.Get("Location")
		if sessionURI == "" {
			return "", fmt.Errorf("gdrive resumable init missing Location header")
		}
		if err := g.validateSessionURI(sessionURI); err != nil {
			return "", err
		}
		return sessionURI, nil
	}
	return "", lastErr
}

// queryResumableOffset issues Google Drive's official resumable status probe
// (`Content-Range: bytes */<total>`) to determine how many bytes the server has
// already durably committed, or whether the upload already completed (200/201).
func (g *GDrive) queryResumableOffset(
	ctx context.Context,
	sessionURI, totalStr string,
) (committed int64, completed *gdriveFileResource, ok bool) {
	tok, err := g.tokenSource.Token(ctx)
	if err != nil {
		return 0, nil, false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, sessionURI, http.NoBody)
	if err != nil {
		return 0, nil, false
	}
	req.ContentLength = 0
	req.Header.Set(headerAuthorization, bearerPrefix+tok)
	req.Header.Set("Content-Range", "bytes */"+totalStr)

	resp, err := g.client.Do(req) //nolint:gosec // sessionURI comes from Google Drive Location header
	if err != nil {
		return 0, nil, false
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, gdriveMaxJSONLimit))
	_ = resp.Body.Close()
	if readErr != nil {
		return 0, nil, false
	}
	if resp.StatusCode == http.StatusPermanentRedirect || resp.StatusCode == 308 {
		if endVal, hasRange := parseResumableRangeEnd(resp.Header.Get("Range")); hasRange {
			return endVal + 1, nil, true
		}
		return 0, nil, true
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var out gdriveFileResource
		if len(body) > 0 && json.Unmarshal(body, &out) == nil {
			return 0, &out, true
		}
		return 0, &out, true
	}
	return 0, nil, false
}

func (g *GDrive) putResumable(
	ctx context.Context,
	parentID, existingID, fileName, contentType string,
	r io.Reader,
	totalSize int64,
) (gdriveFileResource, error) {
	metaMap := map[string]any{
		gdriveMetaKeyName: fileName,
	}
	method := http.MethodPost
	initURL := g.uploadBaseURL + "/upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true&fields=" + gdriveFileFields
	if existingID != "" {
		method = http.MethodPatch
		initURL = fmt.Sprintf("%s/upload/drive/v3/files/%s?uploadType=resumable&supportsAllDrives=true&fields=%s",
			g.uploadBaseURL, url.PathEscape(existingID), gdriveFileFields)
	} else {
		metaMap["parents"] = []string{parentID}
	}
	metaBytes, err := json.Marshal(metaMap)
	if err != nil {
		return gdriveFileResource{}, fmt.Errorf("gdrive resumable metadata: %w", err)
	}

	sessionURI, err := g.initResumableSession(ctx, method, initURL, fileName, contentType, metaBytes, totalSize)
	if err != nil {
		return gdriveFileResource{}, err
	}

	chunkSize := g.resumableChunkSize
	if chunkSize <= 0 {
		chunkSize = gdriveResumableChunkSize
	}
	buf := make([]byte, chunkSize)
	var offset int64
	for {
		n, readErr := io.ReadFull(r, buf)
		isEOF := readErr == io.EOF || readErr == io.ErrUnexpectedEOF
		if readErr != nil && !isEOF {
			return gdriveFileResource{}, fmt.Errorf("gdrive resumable read chunk: %w", readErr)
		}
		if n == 0 && offset > 0 && totalSize >= 0 {
			break
		}

		chunk := buf[:n]
		chunkStart := offset
		chunkEnd := offset + int64(n)
		var totalStr string
		switch {
		case totalSize >= 0:
			totalStr = strconv.FormatInt(totalSize, 10)
		case n == 0 && offset > 0:
			// Unknown-length stream ended on exact chunkSize boundary: finalize with bytes */<offset>.
			totalStr = strconv.FormatInt(offset, 10)
		case isEOF:
			totalStr = strconv.FormatInt(chunkEnd, 10)
		default:
			totalStr = "*"
		}

		sendOffset := chunkStart
		var lastChunkErr error
		chunkDone := false
		chunkRefreshed := false
		for attempt := 0; attempt <= gdriveMaxRetryAttempts; attempt++ {
			var sub []byte
			if len(chunk) > 0 {
				sub = chunk[sendOffset-chunkStart:]
			}
			tok, tokErr := g.tokenSource.Token(ctx)
			if tokErr != nil {
				return gdriveFileResource{}, tokErr
			}
			putReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPut, sessionURI, bytes.NewReader(sub))
			if reqErr != nil {
				return gdriveFileResource{}, fmt.Errorf("gdrive resumable chunk req: %w", reqErr)
			}
			putReq.ContentLength = int64(len(sub))
			putReq.Header.Set(headerAuthorization, bearerPrefix+tok)
			if len(sub) == 0 {
				putReq.Header.Set("Content-Range", "bytes */"+totalStr)
			} else {
				putReq.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%s", sendOffset, chunkEnd-1, totalStr))
			}

			putResp, doErr := g.client.Do(putReq) //nolint:gosec // sessionURI comes from Google Drive Location header
			if doErr != nil {
				lastChunkErr = fmt.Errorf("gdrive resumable upload chunk: %w", redactTransportErr(doErr))
				if attempt < gdriveMaxRetryAttempts && ctx.Err() == nil {
					if waitErr := waitRetry(ctx, g.retryDelay(attempt, "")); waitErr != nil {
						return gdriveFileResource{}, waitErr
					}
					if committed, doneRes, probed := g.queryResumableOffset(ctx, sessionURI, totalStr); probed {
						if doneRes != nil {
							return *doneRes, nil
						}
						if committed >= chunkEnd {
							offset = chunkEnd
							chunkDone = true
							break
						}
						if committed > sendOffset && committed < chunkEnd {
							sendOffset = committed
						}
					}
					continue
				}
				return gdriveFileResource{}, lastChunkErr
			}
			chunkBody, chunkReadErr := io.ReadAll(io.LimitReader(putResp.Body, gdriveMaxJSONLimit))
			_ = putResp.Body.Close()
			if chunkReadErr != nil {
				return gdriveFileResource{}, fmt.Errorf("gdrive resumable read response: %w", chunkReadErr)
			}

			if putResp.StatusCode == http.StatusPermanentRedirect || putResp.StatusCode == 308 {
				if isEOF {
					return gdriveFileResource{}, fmt.Errorf("gdrive resumable unexpected 308 at EOF")
				}
				if endVal, hasRange := parseResumableRangeEnd(putResp.Header.Get("Range")); hasRange {
					committed := endVal + 1
					if committed > sendOffset && committed < chunkEnd {
						sendOffset = committed
						continue
					}
				}
				offset = chunkEnd
				chunkDone = true
				break
			}
			if putResp.StatusCode >= 300 {
				rawStr := strings.TrimSpace(string(chunkBody))
				if g.handleUnauthorized(putResp.StatusCode, &chunkRefreshed) {
					attempt--
					continue
				}
				lastChunkErr = mapHTTPStatusError("gdrive resumable chunk", fileName, putResp.StatusCode, rawStr)
				if attempt < gdriveMaxRetryAttempts && isRetryableGDriveStatus(putResp.StatusCode, rawStr) {
					if waitErr := waitRetry(ctx, g.retryDelay(attempt, putResp.Header.Get("Retry-After"))); waitErr != nil {
						return gdriveFileResource{}, waitErr
					}
					if committed, doneRes, probed := g.queryResumableOffset(ctx, sessionURI, totalStr); probed {
						if doneRes != nil {
							return *doneRes, nil
						}
						if committed >= chunkEnd {
							offset = chunkEnd
							chunkDone = true
							break
						}
						if committed > sendOffset && committed < chunkEnd {
							sendOffset = committed
						}
					}
					continue
				}
				return gdriveFileResource{}, lastChunkErr
			}
			var out gdriveFileResource
			if len(chunkBody) > 0 {
				if jsonErr := json.Unmarshal(chunkBody, &out); jsonErr != nil {
					return gdriveFileResource{}, fmt.Errorf("gdrive resumable decode result: %w", jsonErr)
				}
			}
			return out, nil
		}
		if !chunkDone {
			if lastChunkErr != nil {
				return gdriveFileResource{}, lastChunkErr
			}
			return gdriveFileResource{}, fmt.Errorf("gdrive resumable chunk failed to commit")
		}
	}
	return gdriveFileResource{}, fmt.Errorf("gdrive resumable upload did not complete")
}

func (g *GDrive) validateSessionURI(raw string) error {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return fmt.Errorf("gdrive resumable invalid Location URI: %w", ErrUnsupportedScheme)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme == schemeHTTPS {
		baseParsed, bErr := url.Parse(g.uploadBaseURL)
		if bErr != nil || baseParsed.Host == "" {
			return fmt.Errorf("gdrive resumable unconfigured upload base host: %w", ErrUnsupportedScheme)
		}
		if strings.EqualFold(parsed.Host, baseParsed.Host) || strings.HasSuffix(strings.ToLower(parsed.Hostname()), ".googleapis.com") {
			return nil
		}
		return fmt.Errorf("gdrive resumable untrusted session host %q: %w", parsed.Host, ErrUnsupportedScheme)
	}
	// Allow plain HTTP only when matching an explicitly configured local/test uploadBaseURL.
	if scheme == schemeHTTP {
		if baseParsed, bErr := url.Parse(g.uploadBaseURL); bErr == nil &&
			strings.EqualFold(baseParsed.Scheme, schemeHTTP) &&
			strings.EqualFold(parsed.Host, baseParsed.Host) {
			return nil
		}
	}
	return fmt.Errorf("gdrive resumable insecure Location scheme %q: %w", parsed.Scheme, ErrUnsupportedScheme)
}
