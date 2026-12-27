package vfs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

type uriOptions struct {
	gdriveTokenSource TokenSource
	httpClient        *http.Client
	s3Cfg             *S3Config
	gdriveCfg         *GDriveConfig
	profileRegistry   *ProfileRegistry
	profiles          map[string]ProfileConfig
	s3Profiles        map[string]S3Config
	gdriveAccounts    map[string]GDriveConfig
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

// WithS3ProfileMap configures named S3-compatible profiles keyed by @<profile>
// for multi-cloud s3://@<profile>/<bucket>/<prefix> routing.
func WithS3ProfileMap(profiles map[string]S3Config) Option {
	return func(o *uriOptions) {
		if len(profiles) == 0 {
			return
		}
		if o.s3Profiles == nil {
			o.s3Profiles = make(map[string]S3Config, len(profiles))
		}
		for k := range profiles {
			o.s3Profiles[k] = profiles[k]
		}
	}
}

// WithProfiles configures unified named profiles keyed by @<profile> across
// s3://, gdrive://, and other profile-bearing schemes.
func WithProfiles(profiles map[string]ProfileConfig) Option {
	return func(o *uriOptions) {
		if len(profiles) == 0 {
			return
		}
		if o.profiles == nil {
			o.profiles = make(map[string]ProfileConfig, len(profiles))
		}
		for k := range profiles {
			o.profiles[k] = profiles[k]
		}
	}
}

// WithProfileRegistry configures a pre-validated unified ProfileRegistry for OpenURI.
func WithProfileRegistry(reg *ProfileRegistry) Option {
	return func(o *uriOptions) {
		o.profileRegistry = reg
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

func wrapURIParseError(op, rawURI string, err error) error {
	if errors.Is(err, ErrUnsupportedScheme) {
		return fmt.Errorf("%s %q: %w", op, RedactURL(rawURI), err)
	}
	return fmt.Errorf("%s %q: %w: %w", op, RedactURL(rawURI), err, ErrInvalidPath)
}

// ParseGDriveURI parses a gdrive:// URI into an optional account alias and normalized root path.
//
// Supported forms:
//   - gdrive://workspace/work/...             -> alias="", rootPath="workspace/work/..."
//   - gdrive://@archive_a/workspace/work/...  -> alias="archive_a", rootPath="workspace/work/..."
//   - gdrive://archive_a@workspace/work/...   -> alias="archive_a", rootPath="workspace/work/..."
//
// Embedded passwords (gdrive://alias:secret@...) and traversal segments are strictly rejected.
func ParseGDriveURI(rawURI string) (remoteAlias, rootPath string, err error) {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return "", "", fmt.Errorf("empty gdrive uri: %w", ErrInvalidPath)
	}
	parsed, err := ParseResourceURI(trimmed)
	if err != nil {
		return "", "", wrapURIParseError("parse gdrive uri", rawURI, err)
	}
	if parsed.Scheme != schemeGDrive {
		return "", "", fmt.Errorf("expected gdrive scheme in %q: %w", RedactURL(rawURI), ErrUnsupportedScheme)
	}
	return parsed.Profile, parsed.Path, nil
}

// ParentURI splits a VFS object URI into its parent directory URI and base filename
// using ResourceURI v1 POSIX path semantics while preserving @<profile> and container routing.
func ParentURI(rawURI string) (parentURI, baseName string, err error) {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" {
		return "", "", fmt.Errorf("empty uri: %w", ErrInvalidPath)
	}
	parsed, err := ParseResourceURI(trimmed)
	if err != nil {
		return "", "", wrapURIParseError("parse uri", rawURI, err)
	}
	parent, base, err := parsed.Parent()
	if err != nil {
		return "", "", fmt.Errorf("parent uri %q: %w: %w", RedactURL(rawURI), err, ErrInvalidPath)
	}
	return parent, base, nil
}

// OpenURI constructs a unified FS instance from a ResourceURI v1 string such as:
//   - mem://[prefix]
//   - file:///abs/root/dir
//   - s3://[@profile/]bucket[/prefix]
//   - gdrive://[@profile/][folder/prefix]
//   - http(s)://host[:port][/prefix]
//
// Embedded credentials, encoded traversal (%2e/%252e), forbidden vendor/region schemes,
// unknown @<profile> references, and profile scheme mismatches all fail closed.
func OpenURI(ctx context.Context, rawURI string, opts ...Option) (FS, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("open uri context: %w", err)
	}
	trimmed := strings.TrimSpace(rawURI)
	parsed, err := ParseResourceURI(trimmed)
	if err != nil {
		return nil, wrapURIParseError("open uri", rawURI, err)
	}

	cfg := &uriOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}

	switch parsed.Scheme {
	case schemeMem:
		return NewMemWithPrefix(parsed.Path)

	case schemeFile:
		if cfg.readOnly {
			return NewLocalReadOnly(parsed.Path)
		}
		return NewLocal(parsed.Path)

	case schemeHTTP, schemeHTTPS:
		return NewHTTP(trimmed, cfg.httpClient)

	case schemeS3:
		return openS3FromURI(parsed, cfg)

	case schemeGDrive:
		return openGDriveFromURI(parsed, cfg)

	default:
		return nil, fmt.Errorf("scheme %q: %w", parsed.Scheme, ErrUnsupportedScheme)
	}
}

func openS3FromURI(parsed ResourceURI, cfg *uriOptions) (*S3, error) {
	if parsed.Profile != "" {
		return openS3WithProfile(parsed, cfg)
	}

	s3Cfg := S3Config{}
	if cfg.s3Cfg != nil {
		s3Cfg = *cfg.s3Cfg
	}
	if s3Cfg.HTTPClient == nil {
		s3Cfg.HTTPClient = cfg.httpClient
	}
	if parsed.Container != "" {
		s3Cfg.Bucket = parsed.Container
	}
	if parsed.Path != "" {
		s3Cfg.Prefix = parsed.Path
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
}

func openS3WithProfile(parsed ResourceURI, cfg *uriOptions) (*S3, error) {
	profileName := parsed.Profile

	// Priority 1: explicit programmatic S3 profile map.
	if profCfg, ok := cfg.s3Profiles[profileName]; ok {
		s3Cfg := profCfg
		s3Cfg.Profile = profileName
		if s3Cfg.HTTPClient == nil {
			if cfg.s3Cfg != nil && cfg.s3Cfg.HTTPClient != nil {
				s3Cfg.HTTPClient = cfg.s3Cfg.HTTPClient
			} else {
				s3Cfg.HTTPClient = cfg.httpClient
			}
		}
		if cfg.s3Cfg != nil {
			if s3Cfg.MultipartThreshold == 0 {
				s3Cfg.MultipartThreshold = cfg.s3Cfg.MultipartThreshold
			}
			if s3Cfg.MultipartPartSize == 0 {
				s3Cfg.MultipartPartSize = cfg.s3Cfg.MultipartPartSize
			}
		}
		s3Cfg.Bucket = parsed.Container
		s3Cfg.Prefix = parsed.Path
		return NewS3(s3Cfg)
	}

	// Priority 2: unified ProfileRegistry (VFS_PROFILES_FILE -> VFS_PROFILES_JSON -> WithProfileRegistry -> WithProfiles).
	reg, err := resolveMergedProfileRegistry(cfg)
	if err != nil {
		return nil, err
	}
	prof, lookupErr := reg.Lookup(profileName, schemeS3)
	if lookupErr != nil {
		if errors.Is(lookupErr, ErrProfileNotFound) {
			if _, isGDrive := cfg.gdriveAccounts[profileName]; isGDrive {
				return nil, fmt.Errorf("profile %q declares scheme %q, cannot use with %q: %w", profileName, schemeGDrive, schemeS3, ErrProfileSchemeMismatch)
			}
		}
		return nil, lookupErr
	}

	s3Cfg, err := resolveS3ProfileConfig(profileName, prof, cfg.s3Cfg, cfg.httpClient)
	if err != nil {
		return nil, err
	}
	s3Cfg.Bucket = parsed.Container
	s3Cfg.Prefix = parsed.Path
	return NewS3(s3Cfg)
}

func openGDriveFromURI(parsed ResourceURI, cfg *uriOptions) (*GDrive, error) {
	uriAlias := parsed.Profile
	uriRootPath := parsed.Path

	rclonePath := strings.TrimSpace(cfg.rcloneConfPath)
	if rclonePath == "" {
		rclonePath = strings.TrimSpace(os.Getenv("VFS_GDRIVE_RCLONE_CONF"))
	}
	rcloneRemote := strings.TrimSpace(cfg.rcloneRemoteName)
	if rcloneRemote == "" {
		rcloneRemote = strings.TrimSpace(os.Getenv("VFS_GDRIVE_RCLONE_REMOTE"))
	}

	gdCfg := GDriveConfig{}
	if uriAlias != "" {
		// Named @<profile> URIs inherit only transport/tuning defaults from cfg.gdriveCfg;
		// NEVER inherit default TokenSource, RootFolderID, or RemoteAlias.
		if cfg.gdriveCfg != nil {
			gdCfg.HTTPClient = cfg.gdriveCfg.HTTPClient
			gdCfg.BaseURL = cfg.gdriveCfg.BaseURL
			gdCfg.UploadBaseURL = cfg.gdriveCfg.UploadBaseURL
			gdCfg.ResumableChunkSize = cfg.gdriveCfg.ResumableChunkSize
			gdCfg.RetryInitialDelay = cfg.gdriveCfg.RetryInitialDelay
			gdCfg.RetryMaxDelay = cfg.gdriveCfg.RetryMaxDelay
			gdCfg.FileCacheTTL = cfg.gdriveCfg.FileCacheTTL
		}
		gdCfg.RemoteAlias = uriAlias
		gdCfg.RootPath = uriRootPath

		// Priority 1: programmatic account map for explicit @<alias>.
		if acctCfg, ok := cfg.gdriveAccounts[uriAlias]; ok {
			mergeGDriveAccountConfig(&gdCfg, acctCfg)
		}
		if gdCfg.HTTPClient == nil {
			gdCfg.HTTPClient = cfg.httpClient
		}
	} else {
		if cfg.gdriveCfg != nil {
			gdCfg = *cfg.gdriveCfg
		}
		if gdCfg.HTTPClient == nil {
			gdCfg.HTTPClient = cfg.httpClient
		}
		if gdCfg.RootPath == "" {
			gdCfg.RootPath = uriRootPath
		}
		if gdCfg.TokenSource == nil {
			gdCfg.TokenSource = cfg.gdriveTokenSource
		}
	}

	if uriAlias != "" {
		// Priority 2: unified ProfileRegistry (fail closed on scheme mismatch).
		if gdCfg.TokenSource == nil {
			reg, regErr := resolveMergedProfileRegistry(cfg)
			if regErr != nil {
				return nil, regErr
			}
			prof, lookupErr := reg.Lookup(uriAlias, schemeGDrive)
			if lookupErr == nil {
				resolvedCfg, profErr := resolveGDriveProfileConfig(uriAlias, prof, cfg.gdriveCfg, cfg.httpClient, rclonePath)
				if profErr != nil {
					return nil, profErr
				}
				resolvedCfg.RootPath = gdCfg.RootPath
				gdCfg = resolvedCfg
			} else if !errors.Is(lookupErr, ErrProfileNotFound) {
				return nil, lookupErr
			} else if _, isS3 := cfg.s3Profiles[uriAlias]; isS3 {
				return nil, fmt.Errorf("profile %q declares scheme %q, cannot use with %q: %w", uriAlias, schemeS3, schemeGDrive, ErrProfileSchemeMismatch)
			}
		}

		// Priority 3/4: legacy rclone.conf [alias] -> VFS_GDRIVE_ACCOUNTS_JSON[alias].
		// NEG-162-01 / NEG-339-02: Never silently fall back to default account credentials when @<alias> is absent.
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
			return nil, fmt.Errorf("gdrive account profile %q not found in configured credentials: %w: %w", uriAlias, ErrProfileNotFound, ErrNotFound)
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

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}
