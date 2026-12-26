package vfs

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

func isRetryableGDriveStatus(statusCode int, rawBody string) bool {
	if statusCode == http.StatusTooManyRequests || statusCode >= http.StatusInternalServerError {
		return true
	}
	if statusCode == http.StatusForbidden {
		lower := strings.ToLower(rawBody)
		return strings.Contains(lower, "ratelimitexceeded") ||
			strings.Contains(lower, "rate_limit_exceeded") ||
			strings.Contains(lower, "userratelimitexceeded") ||
			strings.Contains(lower, "backenderror")
	}
	return false
}

func (g *GDrive) retryDelay(attempt int, retryAfterHdr string) time.Duration {
	if retryAfterHdr != "" {
		trimmed := strings.TrimSpace(retryAfterHdr)
		if secs, err := strconv.Atoi(trimmed); err == nil && secs > 0 {
			d := time.Duration(secs) * time.Second
			if d > g.retryMaxDelay {
				return g.retryMaxDelay
			}
			return d
		}
		if retryAt, err := http.ParseTime(trimmed); err == nil {
			d := time.Until(retryAt)
			if d < 0 {
				d = 0
			}
			if d > g.retryMaxDelay {
				return g.retryMaxDelay
			}
			return d
		}
	}
	base := g.retryInitialDelay
	if base <= 0 {
		base = gdriveInitialRetryDelay
	}
	capDelay := g.retryMaxDelay
	if capDelay <= 0 {
		capDelay = gdriveMaxRetryDelay
	}
	shift := attempt
	if shift > 20 {
		shift = 20
	}
	upper := base << uint(shift)
	if upper <= 0 || upper > capDelay {
		upper = capDelay
	}
	// Full Jitter exponential backoff in [base/2, upper] to avoid thundering-herd retries.
	half := base / 2
	if upper <= half {
		return upper
	}
	span := int64(upper - half)
	return half + time.Duration(rand.Int64N(span+1)) //nolint:gosec // backoff jitter does not need crypto randomness
}

func waitRetry(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (g *GDrive) handleUnauthorized(statusCode int, refreshed *bool) bool {
	if statusCode != http.StatusUnauthorized || *refreshed {
		return false
	}
	inv, ok := g.tokenSource.(invalidatingTokenSource)
	if !ok || inv == nil {
		return false
	}
	inv.Invalidate()
	*refreshed = true
	return true
}

func (g *GDrive) doAuthedJSON(ctx context.Context, method, fullURL string, body io.Reader, contentType string, dst any) error {
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = io.ReadAll(io.LimitReader(body, gdriveMultipartThreshold+gdriveMaxJSONLimit))
		if err != nil {
			return fmt.Errorf("gdrive buffer request body %s: %w", method, err)
		}
	}

	var lastErr error
	var refreshed bool
	for attempt := 0; attempt <= gdriveMaxRetryAttempts; attempt++ {
		tok, err := g.tokenSource.Token(ctx)
		if err != nil {
			return err
		}
		var reqBody io.Reader = http.NoBody
		if bodyBytes != nil {
			reqBody = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, reqBody)
		if err != nil {
			return fmt.Errorf("gdrive request %s: %w", method, err)
		}
		req.Header.Set(headerAuthorization, bearerPrefix+tok)
		if contentType != "" {
			req.Header.Set(headerContentType, contentType)
		}
		resp, err := g.client.Do(req) //nolint:gosec // fullURL derived from validated GDrive BaseURL
		if err != nil {
			lastErr = fmt.Errorf("gdrive call %s: %w", method, redactTransportErr(err))
			if attempt < gdriveMaxRetryAttempts && ctx.Err() == nil {
				if waitErr := waitRetry(ctx, g.retryDelay(attempt, "")); waitErr != nil {
					return waitErr
				}
				continue
			}
			return lastErr
		}

		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, gdriveMaxJSONLimit))
		_ = resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("gdrive read response: %w", readErr)
		}
		if resp.StatusCode >= 300 {
			if g.handleUnauthorized(resp.StatusCode, &refreshed) {
				attempt--
				continue
			}
			rawStr := strings.TrimSpace(string(raw))
			lastErr = mapHTTPStatusError("gdrive "+strings.ToLower(method), RedactURL(fullURL), resp.StatusCode, rawStr)
			if attempt < gdriveMaxRetryAttempts && isRetryableGDriveStatus(resp.StatusCode, rawStr) {
				if waitErr := waitRetry(ctx, g.retryDelay(attempt, resp.Header.Get("Retry-After"))); waitErr != nil {
					return waitErr
				}
				continue
			}
			return lastErr
		}
		if dst != nil && len(raw) > 0 {
			if jsonErr := json.Unmarshal(raw, dst); jsonErr != nil {
				return fmt.Errorf("gdrive decode json: %w", jsonErr)
			}
		}
		return nil
	}
	return lastErr
}

func escapeDriveQuery(val string) string {
	val = strings.ReplaceAll(val, `\`, `\\`)
	val = strings.ReplaceAll(val, `'`, `\'`)
	return val
}

func sortDriveResourcesNewestFirst(files []gdriveFileResource) {
	sort.SliceStable(files, func(i, j int) bool {
		if files[i].ModifiedTime != files[j].ModifiedTime {
			return files[i].ModifiedTime > files[j].ModifiedTime
		}
		return files[i].ID > files[j].ID
	})
}

func (g *GDrive) findChildren(ctx context.Context, parentID, name string, onlyFolder bool) ([]gdriveFileResource, error) {
	q := fmt.Sprintf("name = '%s' and '%s' in parents and trashed = false", escapeDriveQuery(name), escapeDriveQuery(parentID))
	if onlyFolder {
		q += fmt.Sprintf(" and mimeType = '%s'", gdriveFolderMIME)
	} else {
		q += fmt.Sprintf(" and mimeType != '%s'", gdriveFolderMIME)
	}
	vals := url.Values{}
	vals.Set("q", q)
	vals.Set("fields", "files("+gdriveFileFields+")")
	vals.Set("orderBy", "modifiedTime desc")
	vals.Set("pageSize", "100")
	vals.Set("supportsAllDrives", "true")
	vals.Set("includeItemsFromAllDrives", "true")

	endpoint := g.baseURL + "/drive/v3/files?" + vals.Encode()
	var res gdriveListResponse
	if err := g.doAuthedJSON(ctx, http.MethodGet, endpoint, nil, "", &res); err != nil {
		return nil, err
	}
	if len(res.Files) > 1 {
		sortDriveResourcesNewestFirst(res.Files)
	}
	return res.Files, nil
}

func (g *GDrive) findChild(ctx context.Context, parentID, name string, onlyFolder bool) (*gdriveFileResource, error) {
	files, err := g.findChildren(ctx, parentID, name, onlyFolder)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, nil
	}
	match := files[0]
	return &match, nil
}

func (g *GDrive) deleteFileByID(ctx context.Context, fileID string) error {
	if fileID == "" {
		return nil
	}
	endpoint := fmt.Sprintf("%s/drive/v3/files/%s?supportsAllDrives=true", g.baseURL, url.PathEscape(fileID))
	return g.doAuthedJSON(ctx, http.MethodDelete, endpoint, nil, "", nil)
}

func (g *GDrive) resolveFolder(ctx context.Context, segs []string, createMissing bool) (string, error) {
	parentID := g.rootFolderID
	if len(segs) == 0 {
		return parentID, nil
	}
	curKey := ""
	for _, seg := range segs {
		if curKey == "" {
			curKey = seg
		} else {
			curKey = curKey + "/" + seg
		}
		g.folderMu.RLock()
		cachedID, ok := g.folderCache[curKey]
		g.folderMu.RUnlock()
		if ok {
			parentID = cachedID
			continue
		}

		var resolvedID string
		var resolveErr error
		if createMissing {
			resolvedID, resolveErr = g.ensureFolder(ctx, parentID, curKey, seg)
		} else {
			item, err := g.findChild(ctx, parentID, seg, true)
			if err != nil {
				return "", err
			}
			if item == nil {
				return "", fmt.Errorf("gdrive folder %q: %w", curKey, ErrNotFound)
			}
			resolvedID = item.ID
			g.folderMu.Lock()
			g.folderCache[curKey] = resolvedID
			g.folderMu.Unlock()
		}
		if resolveErr != nil {
			return "", resolveErr
		}
		parentID = resolvedID
	}
	return parentID, nil
}

func (g *GDrive) ensureFolder(ctx context.Context, parentID, cacheKey, folderName string) (string, error) {
	g.folderCreate.Lock()
	defer g.folderCreate.Unlock()

	g.folderMu.RLock()
	if cachedID, ok := g.folderCache[cacheKey]; ok {
		g.folderMu.RUnlock()
		return cachedID, nil
	}
	g.folderMu.RUnlock()

	existing, err := g.findChild(ctx, parentID, folderName, true)
	if err != nil {
		return "", err
	}
	if existing != nil {
		g.folderMu.Lock()
		g.folderCache[cacheKey] = existing.ID
		g.folderMu.Unlock()
		return existing.ID, nil
	}

	meta := map[string]any{
		gdriveMetaKeyName: folderName,
		"mimeType":        gdriveFolderMIME,
		"parents":         []string{parentID},
	}
	payload, err := json.Marshal(meta)
	if err != nil {
		return "", fmt.Errorf("gdrive marshal folder metadata: %w", err)
	}
	endpoint := g.baseURL + "/drive/v3/files?" + gdriveQuerySupportsAllDrive + "&fields=id"
	var created gdriveFileResource
	if err := g.doAuthedJSON(ctx, http.MethodPost, endpoint, bytes.NewReader(payload), "application/json", &created); err != nil {
		return "", err
	}
	if created.ID == "" {
		return "", fmt.Errorf("gdrive create folder %q returned empty id", folderName)
	}
	g.folderMu.Lock()
	g.folderCache[cacheKey] = created.ID
	g.folderMu.Unlock()
	return created.ID, nil
}

func (g *GDrive) invalidateFileCache(cleaned string) {
	if g.fileCacheTTL <= 0 {
		return
	}
	g.fileMu.Lock()
	delete(g.fileCache, cleaned)
	g.fileMu.Unlock()
}

func (g *GDrive) setCachedFile(cleaned string, item *gdriveFileResource) {
	if g.fileCacheTTL <= 0 || item == nil {
		return
	}
	g.fileMu.Lock()
	g.fileCache[cleaned] = gdriveCachedFile{
		expiresAt: time.Now().Add(g.fileCacheTTL),
		item:      *item,
	}
	g.fileMu.Unlock()
}

func (g *GDrive) resolveFile(ctx context.Context, relPath string) (*gdriveFileResource, string, error) {
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return nil, "", err
	}
	if g.fileCacheTTL > 0 {
		now := time.Now()
		g.fileMu.RLock()
		cached, ok := g.fileCache[cleaned]
		g.fileMu.RUnlock()
		if ok && now.Before(cached.expiresAt) {
			copyItem := cached.item
			return &copyItem, cleaned, nil
		}
	}
	segs, err := g.effectiveRelSegments(cleaned)
	if err != nil {
		return nil, "", err
	}
	parentID, err := g.resolveFolder(ctx, segs[:len(segs)-1], false)
	if err != nil {
		return nil, cleaned, err
	}
	item, err := g.findChild(ctx, parentID, segs[len(segs)-1], false)
	if err != nil {
		return nil, cleaned, err
	}
	if item == nil {
		g.invalidateFileCache(cleaned)
		return nil, cleaned, fmt.Errorf("gdrive %q: %w", cleaned, ErrNotFound)
	}
	g.setCachedFile(cleaned, item)
	return item, cleaned, nil
}
