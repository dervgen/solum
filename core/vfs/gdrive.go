package vfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultGDriveBaseURL        = "https://www.googleapis.com"
	defaultGoogleTokenURL       = "https://oauth2.googleapis.com/token" //nolint:gosec // OAuth2 token endpoint URL, not a credential
	gdriveFolderMIME            = "application/vnd.google-apps.folder"
	gdriveRootDefault           = "root"
	gdriveMultipartThreshold    = 8 << 20 // 8 MiB multipart threshold
	gdriveResumableChunkSize    = 8 << 20 // 8 MiB chunk size (256 KiB multiple)
	gdriveChunkAlignBytes       = 256 << 10
	gdriveMaxJSONLimit          = 8 << 20
	gdriveMaxRcloneLimit        = 2 << 20
	gdriveTokenRefreshSkew      = 60 * time.Second
	gdriveQuerySupportsAllDrive = "supportsAllDrives=true&includeItemsFromAllDrives=true"
	gdriveFileFields            = "id,name,mimeType,size,modifiedTime,md5Checksum"
	gdriveMaxRetryAttempts      = 8
	gdriveInitialRetryDelay     = 500 * time.Millisecond
	gdriveMaxRetryDelay         = 16 * time.Second
	gdriveDefaultFileCacheTTL   = 30 * time.Second
	schemeGDrivePrefix          = "gdrive://"
	headerAuthorization         = "Authorization"
	bearerPrefix                = "Bearer "
	gdriveMetaKeyName           = "name"
)

// GDriveConfig configures a Google Drive REST API v3 VFS backend.
type GDriveConfig struct {
	HTTPClient         *http.Client
	TokenSource        TokenSource
	BaseURL            string
	UploadBaseURL      string
	RootFolderID       string
	RootPath           string
	RemoteAlias        string
	ResumableChunkSize int
	RetryInitialDelay  time.Duration
	RetryMaxDelay      time.Duration
	FileCacheTTL       time.Duration
}

type gdriveCachedFile struct {
	expiresAt time.Time
	item      gdriveFileResource
}

// GDrive implements FS and PrefixLister backed by Google Drive API v3.
type GDrive struct {
	tokenSource        TokenSource
	client             *http.Client
	folderCache        map[string]string
	fileCache          map[string]gdriveCachedFile
	baseURL            string
	uploadBaseURL      string
	rootFolderID       string
	rootPath           string
	remoteAlias        string
	retryInitialDelay  time.Duration
	retryMaxDelay      time.Duration
	fileCacheTTL       time.Duration
	resumableChunkSize int
	folderMu           sync.RWMutex
	fileMu             sync.RWMutex
	folderCreate       sync.Mutex
}

// NewGDrive creates a Google Drive VFS backend.
func NewGDrive(cfg GDriveConfig) (*GDrive, error) {
	if cfg.TokenSource == nil {
		return nil, fmt.Errorf("gdrive vfs requires TokenSource: %w", ErrPermission)
	}
	remoteAlias := strings.TrimSpace(cfg.RemoteAlias)
	if remoteAlias != "" {
		if err := ValidateGDriveAlias(remoteAlias); err != nil {
			return nil, err
		}
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultGDriveBaseURL
	}
	uploadURL := strings.TrimRight(strings.TrimSpace(cfg.UploadBaseURL), "/")
	if uploadURL == "" {
		uploadURL = baseURL
	}
	rootID := strings.TrimSpace(cfg.RootFolderID)
	if rootID == "" {
		rootID = gdriveRootDefault
	}
	rootPath, err := cleanPathAllowEmpty(cfg.RootPath)
	if err != nil {
		return nil, fmt.Errorf("gdrive vfs root path: %w", err)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = newDefaultStreamingHTTPClient()
	}
	chunkSize := cfg.ResumableChunkSize
	if chunkSize <= 0 {
		chunkSize = gdriveResumableChunkSize
	} else if chunkSize > gdriveChunkAlignBytes {
		chunkSize = (chunkSize / gdriveChunkAlignBytes) * gdriveChunkAlignBytes
	}
	initDelay := cfg.RetryInitialDelay
	if initDelay <= 0 {
		initDelay = gdriveInitialRetryDelay
	}
	maxDelay := cfg.RetryMaxDelay
	if maxDelay <= 0 {
		maxDelay = gdriveMaxRetryDelay
	}
	if maxDelay < initDelay {
		maxDelay = initDelay
	}
	fileCacheTTL := cfg.FileCacheTTL
	if fileCacheTTL == 0 {
		fileCacheTTL = gdriveDefaultFileCacheTTL
	}
	return &GDrive{
		tokenSource:        cfg.TokenSource,
		client:             client,
		folderCache:        make(map[string]string),
		fileCache:          make(map[string]gdriveCachedFile),
		baseURL:            baseURL,
		uploadBaseURL:      uploadURL,
		rootFolderID:       rootID,
		rootPath:           rootPath,
		remoteAlias:        remoteAlias,
		resumableChunkSize: chunkSize,
		retryInitialDelay:  initDelay,
		retryMaxDelay:      maxDelay,
		fileCacheTTL:       fileCacheTTL,
	}, nil
}

type gdriveFileResource struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	MimeType     string `json:"mimeType"`
	ModifiedTime string `json:"modifiedTime"`
	MD5Checksum  string `json:"md5Checksum"`
	Size         string `json:"size"`
}

type gdriveListResponse struct {
	NextPageToken string               `json:"nextPageToken"`
	Files         []gdriveFileResource `json:"files"`
}

func (g *GDrive) effectiveRelSegments(relPath string) ([]string, error) {
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return nil, err
	}
	if g.rootPath == "" {
		return strings.Split(cleaned, "/"), nil
	}
	combined := g.rootPath + "/" + cleaned
	return strings.Split(combined, "/"), nil
}

// Open streams file contents from Google Drive with 401 refresh and
// Full-Jitter exponential backoff on transient 403/429/5xx and transport errors.
func (g *GDrive) Open(ctx context.Context, relPath string) (io.ReadCloser, FileInfo, error) {
	item, cleaned, err := g.resolveFile(ctx, relPath)
	if err != nil {
		return nil, FileInfo{}, err
	}
	downloadURL := fmt.Sprintf("%s/drive/v3/files/%s?alt=media&supportsAllDrives=true",
		g.baseURL, url.PathEscape(item.ID))
	var lastErr error
	var refreshed bool
	for attempt := 0; attempt <= gdriveMaxRetryAttempts; attempt++ {
		tok, tokErr := g.tokenSource.Token(ctx)
		if tokErr != nil {
			return nil, FileInfo{}, tokErr
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, http.NoBody)
		if reqErr != nil {
			return nil, FileInfo{}, fmt.Errorf("gdrive open request: %w", reqErr)
		}
		req.Header.Set(headerAuthorization, bearerPrefix+tok)
		resp, doErr := g.client.Do(req) //nolint:gosec // downloadURL derived from validated GDrive BaseURL and item.ID
		if doErr != nil {
			lastErr = fmt.Errorf("gdrive open %q: %w", cleaned, redactTransportErr(doErr))
			if attempt < gdriveMaxRetryAttempts && ctx.Err() == nil {
				if waitErr := waitRetry(ctx, g.retryDelay(attempt, "")); waitErr != nil {
					return nil, FileInfo{}, waitErr
				}
				continue
			}
			return nil, FileInfo{}, lastErr
		}
		if resp.StatusCode >= 300 {
			msg := readBoundedErrorBody(resp.Body)
			retryAfter := resp.Header.Get("Retry-After")
			status := resp.StatusCode
			_ = resp.Body.Close()
			if status == http.StatusNotFound {
				g.invalidateFileCache(cleaned)
			}
			if g.handleUnauthorized(status, &refreshed) {
				attempt--
				continue
			}
			lastErr = mapHTTPStatusError("gdrive open", cleaned, status, msg)
			if attempt < gdriveMaxRetryAttempts && isRetryableGDriveStatus(status, msg) {
				if waitErr := waitRetry(ctx, g.retryDelay(attempt, retryAfter)); waitErr != nil {
					return nil, FileInfo{}, waitErr
				}
				continue
			}
			return nil, FileInfo{}, lastErr
		}
		return resp.Body, toGDriveFileInfo(cleaned, item), nil
	}
	return nil, FileInfo{}, lastErr
}

// OpenRange streams a byte sub-range [offset, offset+length) from Google Drive
// using HTTP Range GET with Full-Jitter exponential backoff on 403/429/5xx.
// Upstream responses that return 200 OK (ignoring Range) or out-of-bounds
// offsets are rejected immediately per NEG-151-02.
func (g *GDrive) OpenRange(ctx context.Context, relPath string, offset, length int64) (io.ReadCloser, FileInfo, error) {
	return g.OpenRangeWithOptions(ctx, relPath, offset, length, nil)
}

// OpenRangeWithOptions streams a byte sub-range [offset, offset+length) from Google Drive
// with optional If-Match precondition and 401 refresh retry.
func (g *GDrive) OpenRangeWithOptions(
	ctx context.Context,
	relPath string,
	offset, length int64,
	opts *RangeOptions,
) (io.ReadCloser, FileInfo, error) {
	cleaned, err := validateRangeArgs(relPath, offset, length)
	if err != nil {
		return nil, FileInfo{}, err
	}
	item, cleaned, err := g.resolveFile(ctx, cleaned)
	if err != nil {
		return nil, FileInfo{}, err
	}
	info := toGDriveFileInfo(cleaned, item)
	if info.IsDir {
		return nil, FileInfo{}, fmt.Errorf("gdrive open range %q is directory: %w", cleaned, ErrInvalidPath)
	}
	wantLen := length
	if item.Size != "" {
		if offset >= info.Size {
			return nil, FileInfo{}, fmt.Errorf("gdrive open range %q offset %d >= size %d: %w",
				cleaned, offset, info.Size, ErrInvalidPath)
		}
		if remaining := info.Size - offset; wantLen > remaining {
			wantLen = remaining
		}
	}

	downloadURL := fmt.Sprintf("%s/drive/v3/files/%s?alt=media&supportsAllDrives=true",
		g.baseURL, url.PathEscape(item.ID))
	rangeHeader := buildHTTPByteRangeHeader(offset, wantLen)

	var lastErr error
	var refreshed bool
	for attempt := 0; attempt <= gdriveMaxRetryAttempts; attempt++ {
		tok, tokErr := g.tokenSource.Token(ctx)
		if tokErr != nil {
			return nil, FileInfo{}, tokErr
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, http.NoBody)
		if reqErr != nil {
			return nil, FileInfo{}, fmt.Errorf("gdrive open range request: %w", reqErr)
		}
		req.Header.Set(headerAuthorization, bearerPrefix+tok)
		req.Header.Set(headerRange, rangeHeader)
		if opts != nil && opts.IfMatch != "" {
			if hdr := formatIfMatchHeader(opts.IfMatch); hdr != "" {
				req.Header.Set(headerIfMatch, hdr)
			}
		}

		resp, doErr := g.client.Do(req) //nolint:gosec // downloadURL derived from validated GDrive BaseURL and item.ID
		if doErr != nil {
			lastErr = fmt.Errorf("gdrive open range %q: %w", cleaned, redactTransportErr(doErr))
			if attempt < gdriveMaxRetryAttempts && ctx.Err() == nil {
				if waitErr := waitRetry(ctx, g.retryDelay(attempt, "")); waitErr != nil {
					return nil, FileInfo{}, waitErr
				}
				continue
			}
			return nil, FileInfo{}, lastErr
		}

		if resp.StatusCode == http.StatusPartialContent {
			if rawETag := strings.Trim(resp.Header.Get(headerETag), "\""); rawETag != "" {
				info.ETag = rawETag
			}
			rc, valErr := validatePartialHTTPResponse("gdrive open range", cleaned, resp, offset, wantLen, &info)
			if valErr != nil {
				return nil, FileInfo{}, valErr
			}
			return rc, info, nil
		}

		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusRequestedRangeNotSatisfiable || resp.StatusCode == http.StatusPreconditionFailed {
			_, valErr := validatePartialHTTPResponse("gdrive open range", cleaned, resp, offset, wantLen, &info)
			return nil, FileInfo{}, valErr
		}

		msg := readBoundedErrorBody(resp.Body)
		retryAfter := resp.Header.Get("Retry-After")
		statusCode := resp.StatusCode
		_ = resp.Body.Close()
		if statusCode == http.StatusNotFound {
			g.invalidateFileCache(cleaned)
		}
		if g.handleUnauthorized(statusCode, &refreshed) {
			attempt--
			continue
		}

		lastErr = mapHTTPStatusError("gdrive open range", cleaned, statusCode, msg)
		if attempt < gdriveMaxRetryAttempts && isRetryableGDriveStatus(statusCode, msg) {
			if waitErr := waitRetry(ctx, g.retryDelay(attempt, retryAfter)); waitErr != nil {
				return nil, FileInfo{}, waitErr
			}
			continue
		}
		return nil, FileInfo{}, lastErr
	}
	return nil, FileInfo{}, lastErr
}

// Stat returns metadata for a file under Google Drive.
func (g *GDrive) Stat(ctx context.Context, relPath string) (FileInfo, error) {
	item, cleaned, err := g.resolveFile(ctx, relPath)
	if err != nil {
		return FileInfo{}, err
	}
	return toGDriveFileInfo(cleaned, item), nil
}

// List recursively lists files beneath prefix in Google Drive.
func (g *GDrive) List(ctx context.Context, prefix string) ([]FileInfo, error) {
	cleaned, err := cleanPathAllowEmpty(prefix)
	if err != nil {
		return nil, err
	}
	var segs []string
	if g.rootPath != "" {
		segs = append(segs, strings.Split(g.rootPath, "/")...)
	}
	if cleaned != "" {
		segs = append(segs, strings.Split(cleaned, "/")...)
	}
	startFolderID, err := g.resolveFolder(ctx, segs, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}

	var out []FileInfo
	if walkErr := g.walkFolder(ctx, startFolderID, cleaned, &out); walkErr != nil {
		return nil, walkErr
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path < out[j].Path
	})
	return out, nil
}

// ListPrefix efficiently lists non-folder direct children under dirPrefix whose
// filename starts with namePrefix in a single paginated Drive API query (no
// recursive folder traversal). Duplicate Drive filenames are deterministically
// deduplicated keeping the newest modifiedTime (ties broken by ID).
func (g *GDrive) ListPrefix(ctx context.Context, dirPrefix, namePrefix string) ([]FileInfo, error) {
	cleanedDir, err := cleanPathAllowEmpty(dirPrefix)
	if err != nil {
		return nil, err
	}
	var segs []string
	if g.rootPath != "" {
		segs = append(segs, strings.Split(g.rootPath, "/")...)
	}
	if cleanedDir != "" {
		segs = append(segs, strings.Split(cleanedDir, "/")...)
	}
	folderID, err := g.resolveFolder(ctx, segs, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}

	q := fmt.Sprintf("'%s' in parents and trashed = false and mimeType != '%s'",
		escapeDriveQuery(folderID), gdriveFolderMIME)
	if namePrefix != "" {
		q += fmt.Sprintf(" and name contains '%s'", escapeDriveQuery(namePrefix))
	}

	deduped := make(map[string]gdriveFileResource)
	pageToken := ""
	for {
		vals := url.Values{}
		vals.Set("q", q)
		vals.Set("fields", "nextPageToken,files("+gdriveFileFields+")")
		vals.Set("orderBy", "modifiedTime desc")
		vals.Set("pageSize", "1000")
		vals.Set("supportsAllDrives", "true")
		vals.Set("includeItemsFromAllDrives", "true")
		if pageToken != "" {
			vals.Set("pageToken", pageToken)
		}
		endpoint := g.baseURL + "/drive/v3/files?" + vals.Encode()
		var res gdriveListResponse
		if err := g.doAuthedJSON(ctx, http.MethodGet, endpoint, nil, "", &res); err != nil {
			return nil, err
		}
		for i := range res.Files {
			entry := res.Files[i]
			if entry.MimeType == gdriveFolderMIME {
				continue
			}
			if namePrefix != "" && !strings.HasPrefix(entry.Name, namePrefix) {
				continue
			}
			prev, exists := deduped[entry.Name]
			if !exists || entry.ModifiedTime > prev.ModifiedTime ||
				(entry.ModifiedTime == prev.ModifiedTime && entry.ID > prev.ID) {
				deduped[entry.Name] = entry
			}
		}
		if res.NextPageToken == "" {
			break
		}
		pageToken = res.NextPageToken
	}

	out := make([]FileInfo, 0, len(deduped))
	for _, entry := range deduped {
		childRel := entry.Name
		if cleanedDir != "" {
			childRel = cleanedDir + "/" + entry.Name
		}
		e := entry
		out = append(out, toGDriveFileInfo(path.Clean(childRel), &e))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path < out[j].Path
	})
	return out, nil
}

func (g *GDrive) walkFolder(ctx context.Context, folderID, relPrefix string, out *[]FileInfo) error {
	pageToken := ""
	for {
		vals := url.Values{}
		vals.Set("q", fmt.Sprintf("'%s' in parents and trashed = false", escapeDriveQuery(folderID)))
		vals.Set("fields", "nextPageToken,files(id,name,mimeType,size,modifiedTime,md5Checksum)")
		vals.Set("pageSize", "1000")
		vals.Set("supportsAllDrives", "true")
		vals.Set("includeItemsFromAllDrives", "true")
		if pageToken != "" {
			vals.Set("pageToken", pageToken)
		}
		endpoint := g.baseURL + "/drive/v3/files?" + vals.Encode()
		var res gdriveListResponse
		if err := g.doAuthedJSON(ctx, http.MethodGet, endpoint, nil, "", &res); err != nil {
			return err
		}
		for i := range res.Files {
			entry := &res.Files[i]
			childRel := entry.Name
			if relPrefix != "" {
				childRel = relPrefix + "/" + entry.Name
			}
			if entry.MimeType == gdriveFolderMIME {
				if err := g.walkFolder(ctx, entry.ID, childRel, out); err != nil {
					return err
				}
				continue
			}
			*out = append(*out, toGDriveFileInfo(path.Clean(childRel), entry))
		}
		if res.NextPageToken == "" {
			break
		}
		pageToken = res.NextPageToken
	}
	return nil
}

// Delete removes a file in Google Drive.
func (g *GDrive) Delete(ctx context.Context, relPath string) error {
	item, cleaned, err := g.resolveFile(ctx, relPath)
	if err != nil {
		return err
	}
	if delErr := g.deleteFileByID(ctx, item.ID); delErr != nil {
		return delErr
	}
	g.invalidateFileCache(cleaned)
	return nil
}

// URI returns the canonical gdrive:// URI for relPath, preserving @<alias> when configured.
func (g *GDrive) URI(relPath string) string {
	prefix := schemeGDrivePrefix
	if g.remoteAlias != "" {
		prefix = schemeGDrivePrefix + "@" + g.remoteAlias + "/"
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		if g.rootPath == "" {
			if g.remoteAlias != "" {
				return schemeGDrivePrefix + "@" + g.remoteAlias
			}
			return schemeGDrivePrefix
		}
		return prefix + g.rootPath
	}
	if g.rootPath == "" {
		return prefix + cleaned
	}
	return prefix + g.rootPath + "/" + cleaned
}

func toGDriveFileInfo(relPath string, item *gdriveFileResource) FileInfo {
	var sz int64
	if item.Size != "" {
		if parsed, err := strconv.ParseInt(item.Size, 10, 64); err == nil {
			sz = parsed
		}
	}
	var modTime time.Time
	if item.ModifiedTime != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, item.ModifiedTime); err == nil {
			modTime = parsed.UTC()
		}
	}
	return FileInfo{
		ModTime:     modTime,
		Path:        relPath,
		ETag:        item.MD5Checksum,
		ContentType: item.MimeType,
		Size:        sz,
		IsDir:       item.MimeType == gdriveFolderMIME,
	}
}
