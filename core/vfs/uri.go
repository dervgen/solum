package vfs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
)

type uriOptions struct {
	httpClient        *http.Client
	s3Cfg             *S3Config
	gdriveCfg         *GDriveConfig
	gdriveAccounts    map[string]GDriveConfig
	gdriveTokenSource TokenSource
	rcloneConfPath    string
	rcloneRemoteName  string
	readOnly          bool
}

// Option customizes OpenURI backend construction.
type Option func(*uriOptions)

// WithReadOnly opens supported backends (such as Local file://) in read-only mode
// without creating missing directories via os.MkdirAll.
func WithReadOnly() Option {
	return func(o *uriOptions) {
		o.readOnly = true
	}
}

// WithHTTPClient overrides the HTTP client used by HTTP, S3, or GDrive backends.
func WithHTTPClient(client *http.Client) Option {
	return func(o *uriOptions) {
		o.httpClient = client
	}
}

// WithS3Config provides explicit S3 endpoint and credential settings for s3:// URIs.
func WithS3Config(cfg S3Config) Option {
	return func(o *uriOptions) {
		cp := cfg
		o.s3Cfg = &cp
	}
}

// WithGDriveConfig provides explicit Google Drive settings for gdrive:// URIs.
func WithGDriveConfig(cfg GDriveConfig) Option {
	return func(o *uriOptions) {
		cp := cfg
		o.gdriveCfg = &cp
	}
}

// WithGDriveAccountMap configures named Google Drive accounts keyed by @<alias>
// for multi-account gdrive://@<alias>/... URI routing.
func WithGDriveAccountMap(accounts map[string]GDriveConfig) Option {
	return func(o *uriOptions) {
		if len(accounts) == 0 {
			return
		}
		if o.gdriveAccounts == nil {
			o.gdriveAccounts = make(map[string]GDriveConfig, len(accounts))
		}
		for k := range accounts {
			o.gdriveAccounts[k] = accounts[k]
		}
	}
}

// WithGDriveTokenSource sets the Google Drive OAuth2 TokenSource for gdrive:// URIs.
func WithGDriveTokenSource(ts TokenSource) Option {
	return func(o *uriOptions) {
		o.gdriveTokenSource = ts
	}
}

// WithGDriveRcloneConfig loads Google Drive credentials from an rclone INI file.
func WithGDriveRcloneConfig(confPath, remoteName string) Option {
	return func(o *uriOptions) {
		o.rcloneConfPath = confPath
		o.rcloneRemoteName = remoteName
	}
}

// ParseGDriveURI parses a gdrive:// URI into an optional account alias and normalized root path.
//
// Supported forms:
//   - gdrive://dervgen/work/...             -> alias="", rootPath="dervgen/work/..."
//   - gdrive://@archive_a/dervgen/work/...  -> alias="archive_a", rootPath="dervgen/work/..."
//   - gdrive://archive_a@dervgen/work/...   -> alias="archive_a", rootPath="dervgen/work/..."
//
// Embedded passwords (gdrive://alias:secret@...) are strictly rejected with ErrInvalidPath.
func ParseGDriveURI(rawURI string) (remoteAlias, rootPath string, err error) {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return "", "", fmt.Errorf("empty gdrive uri: %w", ErrInvalidPath)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", "", fmt.Errorf("gdrive uri contains control character: %w", ErrInvalidPath)
		}
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("parse gdrive uri %q: %w", RedactURL(rawURI), ErrInvalidPath)
	}
	if !strings.EqualFold(parsed.Scheme, schemeGDrive) {
		return "", "", fmt.Errorf("expected gdrive scheme in %q: %w", RedactURL(rawURI), ErrUnsupportedScheme)
	}
	return parseGDriveParsedURL(parsed)
}

func parseGDriveParsedURL(parsed *url.URL) (remoteAlias, rootPath string, err error) {
	if parsed.User != nil {
		if _, hasPass := parsed.User.Password(); hasPass {
			return "", "", fmt.Errorf("gdrive uri must not embed password or credentials: %w", ErrInvalidPath)
		}
		if parsed.User.Username() == "" {
			// Canonical multi-account syntax: gdrive://@<alias>/dervgen/...
			remoteAlias = strings.TrimSpace(parsed.Host)
			if valErr := ValidateGDriveAlias(remoteAlias); valErr != nil {
				return "", "", valErr
			}
			rootPath, err = cleanPathAllowEmpty(strings.Trim(parsed.Path, "/"))
			if err != nil {
				return "", "", fmt.Errorf("gdrive uri path: %w", err)
			}
			return remoteAlias, rootPath, nil
		}
		// Alternate alias syntax: gdrive://<alias>@dervgen/...
		remoteAlias = strings.TrimSpace(parsed.User.Username())
		if valErr := ValidateGDriveAlias(remoteAlias); valErr != nil {
			return "", "", valErr
		}
		rootPath, err = cleanPathAllowEmpty(combineHostAndPath(parsed.Host, parsed.Path))
		if err != nil {
			return "", "", fmt.Errorf("gdrive uri path: %w", err)
		}
		return remoteAlias, rootPath, nil
	}

	rootPath, err = cleanPathAllowEmpty(combineHostAndPath(parsed.Host, parsed.Path))
	if err != nil {
		return "", "", fmt.Errorf("gdrive uri path: %w", err)
	}
	return "", rootPath, nil
}

// ParentURI splits a VFS object URI into its parent directory URI and base filename
// using POSIX path semantics while preserving scheme authority and gdrive://@<alias> routing.
func ParentURI(rawURI string) (parentURI, baseName string, err error) {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return "", "", fmt.Errorf("empty uri: %w", ErrInvalidPath)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" {
		return "", "", fmt.Errorf("parse uri %q: %w", RedactURL(rawURI), ErrUnsupportedScheme)
	}
	scheme := strings.ToLower(parsed.Scheme)

	switch scheme {
	case schemeGDrive:
		alias, fullPath, parseErr := parseGDriveParsedURL(parsed)
		if parseErr != nil {
			return "", "", parseErr
		}
		if fullPath == "" {
			return "", "", fmt.Errorf("gdrive uri %q has no file path: %w", RedactURL(rawURI), ErrInvalidPath)
		}
		baseName = path.Base(fullPath)
		dir := path.Dir(fullPath)
		if dir == "." {
			dir = ""
		}
		if alias != "" {
			if dir == "" {
				return schemeGDrivePrefix + "@" + alias, baseName, nil
			}
			return schemeGDrivePrefix + "@" + alias + "/" + dir, baseName, nil
		}
		if dir == "" {
			return schemeGDrivePrefix, baseName, nil
		}
		return schemeGDrivePrefix + dir, baseName, nil

	case schemeFile:
		if parsed.Host != "" && !strings.EqualFold(parsed.Host, "localhost") {
			return "", "", fmt.Errorf("file uri %q has unsupported host %q: %w", RedactURL(rawURI), parsed.Host, ErrInvalidPath)
		}
		if parsed.Path == "" || parsed.Path == "/" {
			return "", "", fmt.Errorf("file uri %q has no file path: %w", RedactURL(rawURI), ErrInvalidPath)
		}
		cleanP := path.Clean(parsed.Path)
		baseName = path.Base(cleanP)
		dir := path.Dir(cleanP)
		return "file://" + dir, baseName, nil

	case schemeS3, schemeMem, schemeHTTP, schemeHTTPS:
		cleanP := strings.TrimLeft(path.Clean(parsed.Path), "/")
		if cleanP == "" || cleanP == "." {
			return "", "", fmt.Errorf("uri %q has no object key: %w", RedactURL(rawURI), ErrInvalidPath)
		}
		baseName = path.Base(cleanP)
		dir := path.Dir(cleanP)
		uCopy := *parsed
		uCopy.RawPath = ""
		if dir == "." || dir == "" {
			uCopy.Path = ""
		} else {
			uCopy.Path = "/" + dir
		}
		return uCopy.String(), baseName, nil

	default:
		return "", "", fmt.Errorf("scheme %q: %w", parsed.Scheme, ErrUnsupportedScheme)
	}
}

// OpenURI constructs a unified FS instance from a URI such as:
//   - mem://[prefix]
//   - file:///abs/root/dir
//   - s3://bucket[/prefix]
//   - gdrive://[@account/][folder/prefix]
//   - http(s)://host[:port][/prefix]
func OpenURI(ctx context.Context, rawURI string, opts ...Option) (FS, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("open uri context: %w", err)
	}
	trimmed := strings.TrimSpace(rawURI)
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" {
		return nil, fmt.Errorf("parse uri %q: %w", RedactURL(rawURI), ErrUnsupportedScheme)
	}

	cfg := &uriOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}

	switch strings.ToLower(parsed.Scheme) {
	case schemeMem:
		prefix := combineHostAndPath(parsed.Host, parsed.Path)
		return NewMemWithPrefix(prefix)

	case schemeFile:
		if parsed.Host != "" && !strings.EqualFold(parsed.Host, "localhost") {
			return nil, fmt.Errorf("file uri %q has unsupported host %q: %w", RedactURL(rawURI), parsed.Host, ErrInvalidPath)
		}
		if cfg.readOnly {
			return NewLocalReadOnly(parsed.Path)
		}
		return NewLocal(parsed.Path)

	case schemeHTTP, schemeHTTPS:
		return NewHTTP(trimmed, cfg.httpClient)

	case schemeS3:
		s3Cfg := S3Config{}
		if cfg.s3Cfg != nil {
			s3Cfg = *cfg.s3Cfg
		}
		if s3Cfg.HTTPClient == nil {
			s3Cfg.HTTPClient = cfg.httpClient
		}
		if s3Cfg.Bucket == "" {
			s3Cfg.Bucket = parsed.Host
		}
		if s3Cfg.Prefix == "" {
			s3Cfg.Prefix = strings.Trim(parsed.Path, "/")
		}
		if s3Cfg.Endpoint == "" {
			s3Cfg.Endpoint = os.Getenv("VFS_S3_ENDPOINT")
		}
		if !s3Cfg.PathStyle {
			ps := strings.TrimSpace(os.Getenv("VFS_S3_PATH_STYLE"))
			if strings.EqualFold(ps, "true") || ps == "1" {
				s3Cfg.PathStyle = true
			}
		}
		if s3Cfg.Region == "" {
			s3Cfg.Region = os.Getenv("VFS_S3_REGION")
		}
		if s3Cfg.AccessKeyID == "" {
			s3Cfg.AccessKeyID = firstNonEmptyEnv("VFS_S3_ACCESS_KEY", "AWS_ACCESS_KEY_ID")
		}
		if s3Cfg.SecretAccessKey == "" {
			s3Cfg.SecretAccessKey = firstNonEmptyEnv("VFS_S3_SECRET_KEY", "AWS_SECRET_ACCESS_KEY")
		}
		return NewS3(s3Cfg)

	case schemeGDrive:
		return openGDriveFromURI(parsed, cfg)

	default:
		return nil, fmt.Errorf("scheme %q: %w", parsed.Scheme, ErrUnsupportedScheme)
	}
}

func openGDriveFromURI(parsed *url.URL, cfg *uriOptions) (*GDrive, error) {
	uriAlias, uriRootPath, err := parseGDriveParsedURL(parsed)
	if err != nil {
		return nil, err
	}

	gdCfg := GDriveConfig{}
	if cfg.gdriveCfg != nil {
		gdCfg = *cfg.gdriveCfg
	}
	if gdCfg.RemoteAlias == "" {
		gdCfg.RemoteAlias = uriAlias
	}

	// Priority 1: programmatic account map for explicit @<alias> (or default remote when configured).
	lookupAlias := uriAlias
	if lookupAlias != "" {
		if acctCfg, ok := cfg.gdriveAccounts[lookupAlias]; ok {
			mergeGDriveAccountConfig(&gdCfg, acctCfg)
		}
	}

	if gdCfg.HTTPClient == nil {
		gdCfg.HTTPClient = cfg.httpClient
	}
	if gdCfg.RootPath == "" {
		gdCfg.RootPath = uriRootPath
	}

	// Only apply single-account TokenSource option when URI did not explicitly target a named @<alias>.
	if uriAlias == "" && gdCfg.TokenSource == nil {
		gdCfg.TokenSource = cfg.gdriveTokenSource
	}

	rclonePath := strings.TrimSpace(cfg.rcloneConfPath)
	if rclonePath == "" {
		rclonePath = strings.TrimSpace(os.Getenv("VFS_GDRIVE_RCLONE_CONF"))
	}
	rcloneRemote := strings.TrimSpace(cfg.rcloneRemoteName)
	if rcloneRemote == "" {
		rcloneRemote = strings.TrimSpace(os.Getenv("VFS_GDRIVE_RCLONE_REMOTE"))
	}

	if uriAlias != "" {
		// Explicit @<alias> resolution: rclone.conf [alias] -> VFS_GDRIVE_ACCOUNTS_JSON[alias].
		// NEG-162-01: Never silently fall back to default account credentials when @<alias> is absent.
		if gdCfg.TokenSource == nil && rclonePath != "" {
			ts, rootID, loadErr := LoadRcloneGDriveToken(rclonePath, uriAlias)
			if loadErr == nil {
				if gdCfg.HTTPClient != nil {
					ts.HTTPClient = gdCfg.HTTPClient
				}
				gdCfg.TokenSource = ts
				if gdCfg.RootFolderID == "" && rootID != "" {
					gdCfg.RootFolderID = rootID
				}
			} else if !errors.Is(loadErr, ErrNotFound) {
				return nil, loadErr
			}
		}
		if gdCfg.TokenSource == nil {
			if rawAccounts := strings.TrimSpace(os.Getenv("VFS_GDRIVE_ACCOUNTS_JSON")); rawAccounts != "" {
				accounts, parseErr := ParseGDriveAccountsJSON(rawAccounts)
				if parseErr != nil {
					return nil, parseErr
				}
				if entry, ok := accounts[uriAlias]; ok {
					if oauthTS, isOAuth := entry.TokenSource.(*OAuth2TokenSource); isOAuth && oauthTS != nil && gdCfg.HTTPClient != nil {
						oauthTS.HTTPClient = gdCfg.HTTPClient
					}
					gdCfg.TokenSource = entry.TokenSource
					if gdCfg.RootFolderID == "" && entry.RootFolderID != "" {
						gdCfg.RootFolderID = entry.RootFolderID
					}
				}
			}
		}
		if gdCfg.TokenSource == nil {
			return nil, fmt.Errorf("gdrive account alias %q not found in configured credentials: %w", uriAlias, ErrNotFound)
		}
	} else {
		// Default single-account backward-compatible path.
		if gdCfg.TokenSource == nil && rcloneRemote != "" {
			if acctCfg, ok := cfg.gdriveAccounts[rcloneRemote]; ok {
				mergeGDriveAccountConfig(&gdCfg, acctCfg)
			}
		}
		if gdCfg.TokenSource == nil && rclonePath != "" {
			ts, rootID, loadErr := LoadRcloneGDriveToken(rclonePath, rcloneRemote)
			if loadErr != nil {
				return nil, loadErr
			}
			if gdCfg.HTTPClient != nil {
				ts.HTTPClient = gdCfg.HTTPClient
			}
			gdCfg.TokenSource = ts
			if gdCfg.RootFolderID == "" && rootID != "" {
				gdCfg.RootFolderID = rootID
			}
		}
		if gdCfg.TokenSource == nil && rcloneRemote != "" {
			if rawAccounts := strings.TrimSpace(os.Getenv("VFS_GDRIVE_ACCOUNTS_JSON")); rawAccounts != "" {
				accounts, parseErr := ParseGDriveAccountsJSON(rawAccounts)
				if parseErr != nil {
					return nil, parseErr
				}
				if entry, ok := accounts[rcloneRemote]; ok {
					if oauthTS, isOAuth := entry.TokenSource.(*OAuth2TokenSource); isOAuth && oauthTS != nil && gdCfg.HTTPClient != nil {
						oauthTS.HTTPClient = gdCfg.HTTPClient
					}
					gdCfg.TokenSource = entry.TokenSource
					if gdCfg.RootFolderID == "" && entry.RootFolderID != "" {
						gdCfg.RootFolderID = entry.RootFolderID
					}
				}
			}
		}
		if gdCfg.TokenSource == nil {
			if rawTokJSON := strings.TrimSpace(os.Getenv("VFS_GDRIVE_TOKEN_JSON")); rawTokJSON != "" {
				ts, parseErr := ParseGDriveTokenJSON(rawTokJSON)
				if parseErr != nil {
					return nil, parseErr
				}
				if gdCfg.HTTPClient != nil {
					ts.HTTPClient = gdCfg.HTTPClient
				}
				gdCfg.TokenSource = ts
			} else if tok := strings.TrimSpace(os.Getenv("VFS_GDRIVE_ACCESS_TOKEN")); tok != "" {
				gdCfg.TokenSource = StaticToken(tok)
			}
		}
		if gdCfg.RootFolderID == "" {
			if envRootID := strings.TrimSpace(os.Getenv("VFS_GDRIVE_ROOT_ID")); envRootID != "" {
				gdCfg.RootFolderID = envRootID
			}
		}
	}

	// Allow BYO GCP OAuth client credentials to bypass rclone public client quota contention.
	// For default single-account URIs (uriAlias == ""), VFS_GDRIVE_CLIENT_ID/SECRET always overrides;
	// for named @<alias> accounts, per-account credentials in rclone.conf / VFS_GDRIVE_ACCOUNTS_JSON take precedence.
	if ts, ok := gdCfg.TokenSource.(*OAuth2TokenSource); ok && ts != nil {
		if cid := strings.TrimSpace(os.Getenv("VFS_GDRIVE_CLIENT_ID")); cid != "" && (uriAlias == "" || ts.ClientID == "") {
			ts.ClientID = cid
		}
		if csec := strings.TrimSpace(os.Getenv("VFS_GDRIVE_CLIENT_SECRET")); csec != "" && (uriAlias == "" || ts.ClientSecret == "") {
			ts.ClientSecret = csec
		}
	}

	return NewGDrive(gdCfg)
}

func mergeGDriveAccountConfig(dst *GDriveConfig, src GDriveConfig) {
	if dst.HTTPClient == nil && src.HTTPClient != nil {
		dst.HTTPClient = src.HTTPClient
	}
	if dst.TokenSource == nil && src.TokenSource != nil {
		dst.TokenSource = src.TokenSource
	}
	if dst.BaseURL == "" && src.BaseURL != "" {
		dst.BaseURL = src.BaseURL
	}
	if dst.UploadBaseURL == "" && src.UploadBaseURL != "" {
		dst.UploadBaseURL = src.UploadBaseURL
	}
	if dst.RootFolderID == "" && src.RootFolderID != "" {
		dst.RootFolderID = src.RootFolderID
	}
	if dst.ResumableChunkSize == 0 && src.ResumableChunkSize != 0 {
		dst.ResumableChunkSize = src.ResumableChunkSize
	}
	if dst.RetryInitialDelay == 0 && src.RetryInitialDelay != 0 {
		dst.RetryInitialDelay = src.RetryInitialDelay
	}
	if dst.RetryMaxDelay == 0 && src.RetryMaxDelay != 0 {
		dst.RetryMaxDelay = src.RetryMaxDelay
	}
	if dst.FileCacheTTL == 0 && src.FileCacheTTL != 0 {
		dst.FileCacheTTL = src.FileCacheTTL
	}
}

func combineHostAndPath(host, rawPath string) string {
	h := strings.Trim(host, "/")
	p := strings.Trim(rawPath, "/")
	switch {
	case h == "" && p == "":
		return ""
	case h == "":
		return p
	case p == "":
		return h
	default:
		return h + "/" + p
	}
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}
