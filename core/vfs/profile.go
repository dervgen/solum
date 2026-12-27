package vfs

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	// EnvVFSProfilesJSON holds an inline JSON map of named VFS profiles.
	EnvVFSProfilesJSON = "VFS_PROFILES_JSON"
	// EnvVFSProfilesFile points to a JSON file containing named VFS profiles.
	EnvVFSProfilesFile = "VFS_PROFILES_FILE"

	maxProfilesFileSize = 4 << 20 // 4 MiB safety bound
	credRefEnvPrefix    = "env:"
	credRefRclonePrefix = "rclone:"
	profilesWrapperKey  = "profiles"
)

var (
	// ErrProfileNotFound is returned when an explicit @<profile> is not present in any configured registry.
	ErrProfileNotFound = errors.New("vfs: profile not found")

	// ErrProfileSchemeMismatch is returned when a registered profile declares a scheme different from the URI scheme.
	ErrProfileSchemeMismatch = errors.New("vfs: profile scheme mismatch")

	reEnvVarName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// ProfileConfig describes a logical storage profile addressed by @<profile> in ResourceURI v1.
// Vendor is an observability-only tag; routing uses Scheme, Endpoint, Region, PathStyle, and credentials.
type ProfileConfig struct {
	TokenSource     TokenSource     `json:"-"`
	Scheme          string          `json:"scheme"`
	Vendor          string          `json:"vendor,omitempty"`
	Region          string          `json:"region,omitempty"`
	Endpoint        string          `json:"endpoint,omitempty"`
	RootFolderID    string          `json:"root_folder_id,omitempty"`
	CredentialsRef  string          `json:"credentials_ref,omitempty"`
	AccessKeyID     string          `json:"access_key_id,omitempty"`
	SecretAccessKey string          `json:"secret_access_key,omitempty"`
	AccessToken     string          `json:"access_token,omitempty"`
	RefreshToken    string          `json:"refresh_token,omitempty"`
	ClientID        string          `json:"client_id,omitempty"`
	ClientSecret    string          `json:"client_secret,omitempty"`
	TokenURL        string          `json:"token_url,omitempty"`
	Expiry          string          `json:"expiry,omitempty"`
	BaseURL         string          `json:"base_url,omitempty"`
	UploadBaseURL   string          `json:"upload_base_url,omitempty"`
	RcloneConf      string          `json:"rclone_conf,omitempty"`
	RcloneRemote    string          `json:"rclone_remote,omitempty"`
	Token           json.RawMessage `json:"token,omitempty"`
	PathStyle       bool            `json:"path_style,omitempty"`
}

// ProfileRegistry stores validated named storage profiles keyed by @<profile>.
type ProfileRegistry struct {
	profiles map[string]ProfileConfig
}

// NewProfileRegistry validates and constructs a ProfileRegistry from a map of named profiles.
func NewProfileRegistry(profiles map[string]ProfileConfig) (*ProfileRegistry, error) {
	out := make(map[string]ProfileConfig, len(profiles))
	for name := range profiles {
		normalized, err := validateProfileConfig(name, profiles[name])
		if err != nil {
			return nil, err
		}
		out[name] = normalized
	}
	return &ProfileRegistry{profiles: out}, nil
}

func validateProfileConfig(name string, prof ProfileConfig) (ProfileConfig, error) {
	if !reResourceProfile.MatchString(name) {
		return ProfileConfig{}, fmt.Errorf("profile name %q: %w", name, ErrInvalidProfile)
	}
	scheme := strings.ToLower(strings.TrimSpace(prof.Scheme))
	if scheme == "" {
		return ProfileConfig{}, fmt.Errorf("profile %q missing scheme: %w", name, ErrUnsupportedScheme)
	}
	spec, ok := resourceSchemeRegistry[scheme]
	if !ok {
		return ProfileConfig{}, fmt.Errorf("profile %q unsupported scheme %q: %w", name, prof.Scheme, ErrUnsupportedScheme)
	}
	if !spec.allowProfile {
		return ProfileConfig{}, fmt.Errorf("profile %q scheme %q does not allow @profile: %w", name, scheme, ErrProfileNotAllowed)
	}

	cp := prof
	cp.Scheme = scheme
	cp.Vendor = strings.TrimSpace(prof.Vendor)
	cp.Region = strings.TrimSpace(prof.Region)
	cp.Endpoint = strings.TrimSpace(prof.Endpoint)
	cp.RootFolderID = strings.TrimSpace(prof.RootFolderID)
	cp.CredentialsRef = strings.TrimSpace(prof.CredentialsRef)
	cp.AccessKeyID = strings.TrimSpace(prof.AccessKeyID)
	cp.SecretAccessKey = strings.TrimSpace(prof.SecretAccessKey)
	cp.AccessToken = strings.TrimSpace(prof.AccessToken)
	cp.RefreshToken = strings.TrimSpace(prof.RefreshToken)
	cp.ClientID = strings.TrimSpace(prof.ClientID)
	cp.ClientSecret = strings.TrimSpace(prof.ClientSecret)
	cp.TokenURL = strings.TrimSpace(prof.TokenURL)
	cp.Expiry = strings.TrimSpace(prof.Expiry)
	cp.BaseURL = strings.TrimSpace(prof.BaseURL)
	cp.UploadBaseURL = strings.TrimSpace(prof.UploadBaseURL)
	cp.RcloneConf = strings.TrimSpace(prof.RcloneConf)
	cp.RcloneRemote = strings.TrimSpace(prof.RcloneRemote)
	return cp, nil
}

// ParseProfilesJSON parses a JSON map (or {"profiles": {...}} document) into a ProfileRegistry.
func ParseProfilesJSON(raw string) (*ProfileRegistry, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("empty profiles json: %w", ErrInvalidURI)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &top); err != nil {
		return nil, fmt.Errorf("parse profiles json: %w", err)
	}

	rawEntries := top
	if wrapped, hasWrapped := top[profilesWrapperKey]; hasWrapped {
		var probe struct {
			Scheme string `json:"scheme"`
		}
		if err := json.Unmarshal(wrapped, &probe); err == nil && strings.TrimSpace(probe.Scheme) == "" {
			if len(top) > 1 {
				return nil, fmt.Errorf("profiles json wrapper %q must not be combined with sibling keys: %w", profilesWrapperKey, ErrInvalidURI)
			}
			var unwrapped map[string]json.RawMessage
			if err := json.Unmarshal(wrapped, &unwrapped); err != nil {
				return nil, fmt.Errorf("parse %q wrapper object: %w: %w", profilesWrapperKey, err, ErrInvalidURI)
			}
			rawEntries = unwrapped
		}
	}

	parsed := make(map[string]ProfileConfig, len(rawEntries))
	for name, entryRaw := range rawEntries {
		if len(bytes.TrimSpace(entryRaw)) == 0 || bytes.Equal(bytes.TrimSpace(entryRaw), []byte("null")) {
			return nil, fmt.Errorf("profile %q entry is null: %w", name, ErrInvalidURI)
		}
		var prof ProfileConfig
		if err := json.Unmarshal(entryRaw, &prof); err != nil {
			return nil, fmt.Errorf("parse profile %q: %w", name, err)
		}
		parsed[name] = prof
	}
	return NewProfileRegistry(parsed)
}

// LoadProfilesFile loads and validates a ProfileRegistry from a JSON file path.
func LoadProfilesFile(filePath string) (*ProfileRegistry, error) {
	cleaned := strings.TrimSpace(filePath)
	if cleaned == "" {
		return nil, fmt.Errorf("empty profiles file path: %w", ErrInvalidPath)
	}
	f, err := os.Open(cleaned) //nolint:gosec // caller or env-configured profiles file path
	if err != nil {
		return nil, fmt.Errorf("open profiles file %q: %w", cleaned, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxProfilesFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read profiles file %q: %w", cleaned, err)
	}
	if len(data) > maxProfilesFileSize {
		return nil, fmt.Errorf("profiles file %q exceeds %d bytes: %w", cleaned, maxProfilesFileSize, ErrInvalidURI)
	}
	return ParseProfilesJSON(string(data))
}

// LoadProfilesFromEnv loads profiles from VFS_PROFILES_FILE and overlays VFS_PROFILES_JSON.
// When neither environment variable is set, an empty registry is returned without error.
func LoadProfilesFromEnv() (*ProfileRegistry, error) {
	merged := make(map[string]ProfileConfig)
	if filePath := strings.TrimSpace(os.Getenv(EnvVFSProfilesFile)); filePath != "" {
		fileReg, err := LoadProfilesFile(filePath)
		if err != nil {
			return nil, err
		}
		for k := range fileReg.profiles {
			merged[k] = fileReg.profiles[k]
		}
	}
	if rawJSON := strings.TrimSpace(os.Getenv(EnvVFSProfilesJSON)); rawJSON != "" {
		envReg, err := ParseProfilesJSON(rawJSON)
		if err != nil {
			return nil, err
		}
		for k := range envReg.profiles {
			merged[k] = envReg.profiles[k]
		}
	}
	return &ProfileRegistry{profiles: merged}, nil
}

// Lookup resolves a profile by name and enforces scheme equality when expectedScheme is non-empty.
// Missing profiles fail closed with ErrProfileNotFound (also matching ErrNotFound).
// Scheme mismatches fail closed with ErrProfileSchemeMismatch.
func (r *ProfileRegistry) Lookup(name, expectedScheme string) (ProfileConfig, error) {
	if !reResourceProfile.MatchString(name) {
		return ProfileConfig{}, fmt.Errorf("profile name %q: %w", name, ErrInvalidProfile)
	}
	if r == nil {
		return ProfileConfig{}, fmt.Errorf("profile %q not found: %w: %w", name, ErrProfileNotFound, ErrNotFound)
	}
	prof, ok := r.profiles[name]
	if !ok {
		return ProfileConfig{}, fmt.Errorf("profile %q not found: %w: %w", name, ErrProfileNotFound, ErrNotFound)
	}
	want := strings.ToLower(strings.TrimSpace(expectedScheme))
	if want != "" && prof.Scheme != want {
		return ProfileConfig{}, fmt.Errorf("profile %q declares scheme %q, cannot use with %q: %w", name, prof.Scheme, want, ErrProfileSchemeMismatch)
	}
	return prof, nil
}

// Get returns a profile by name without scheme enforcement.
func (r *ProfileRegistry) Get(name string) (ProfileConfig, bool) {
	if r == nil {
		return ProfileConfig{}, false
	}
	prof, ok := r.profiles[name]
	return prof, ok
}

// Names returns the sorted list of registered profile names.
func (r *ProfileRegistry) Names() []string {
	if r == nil || len(r.profiles) == 0 {
		return nil
	}
	names := make([]string, 0, len(r.profiles))
	for name := range r.profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func resolveMergedProfileRegistry(cfg *uriOptions) (*ProfileRegistry, error) {
	reg, err := LoadProfilesFromEnv()
	if err != nil {
		return nil, err
	}
	merged := make(map[string]ProfileConfig, len(reg.profiles)+len(cfg.profiles))
	for k := range reg.profiles {
		merged[k] = reg.profiles[k]
	}
	if cfg.profileRegistry != nil {
		for k := range cfg.profileRegistry.profiles {
			normalized, valErr := validateProfileConfig(k, cfg.profileRegistry.profiles[k])
			if valErr != nil {
				return nil, valErr
			}
			merged[k] = normalized
		}
	}
	for k := range cfg.profiles {
		normalized, valErr := validateProfileConfig(k, cfg.profiles[k])
		if valErr != nil {
			return nil, valErr
		}
		merged[k] = normalized
	}
	return &ProfileRegistry{profiles: merged}, nil
}

func resolveS3ProfileConfig(name string, prof ProfileConfig, base *S3Config, httpClient *http.Client) (S3Config, error) {
	out := S3Config{
		Profile:         name,
		Endpoint:        prof.Endpoint,
		Region:          prof.Region,
		AccessKeyID:     prof.AccessKeyID,
		SecretAccessKey: prof.SecretAccessKey,
		PathStyle:       prof.PathStyle,
	}
	if base != nil {
		out.HTTPClient = base.HTTPClient
		out.MultipartThreshold = base.MultipartThreshold
		out.MultipartPartSize = base.MultipartPartSize
	}
	if out.HTTPClient == nil {
		out.HTTPClient = httpClient
	}
	if prof.CredentialsRef != "" {
		ak, sk, err := resolveS3CredentialsRef(name, prof.CredentialsRef)
		if err != nil {
			return S3Config{}, err
		}
		if out.AccessKeyID == "" {
			out.AccessKeyID = ak
		}
		if out.SecretAccessKey == "" {
			out.SecretAccessKey = sk
		}
	}
	return out, nil
}

func resolveS3CredentialsRef(profileName, ref string) (accessKey, secretKey string, err error) {
	trimmed := strings.TrimSpace(ref)
	if !strings.HasPrefix(trimmed, credRefEnvPrefix) {
		return "", "", fmt.Errorf("s3 profile %q unsupported credentials_ref %q: %w", profileName, trimmed, ErrPermission)
	}
	varName := strings.TrimSpace(strings.TrimPrefix(trimmed, credRefEnvPrefix))
	if !reEnvVarName.MatchString(varName) {
		return "", "", fmt.Errorf("s3 profile %q invalid env credentials_ref %q: %w", profileName, trimmed, ErrPermission)
	}

	raw := strings.TrimSpace(os.Getenv(varName))
	if raw != "" {
		if strings.HasPrefix(raw, "{") {
			var payload struct {
				AccessKeyID     string `json:"access_key_id"`
				SecretAccessKey string `json:"secret_access_key"`
				AccessKey       string `json:"access_key"`
				SecretKey       string `json:"secret_key"`
			}
			if uErr := json.Unmarshal([]byte(raw), &payload); uErr != nil {
				return "", "", fmt.Errorf("s3 profile %q parse env %s json: %w: %w", profileName, varName, uErr, ErrPermission)
			}
			ak := strings.TrimSpace(payload.AccessKeyID)
			if ak == "" {
				ak = strings.TrimSpace(payload.AccessKey)
			}
			sk := strings.TrimSpace(payload.SecretAccessKey)
			if sk == "" {
				sk = strings.TrimSpace(payload.SecretKey)
			}
			if ak == "" || sk == "" {
				return "", "", fmt.Errorf("s3 profile %q env %s json missing access_key_id or secret_access_key: %w", profileName, varName, ErrPermission)
			}
			return ak, sk, nil
		}
		if ak, sk, ok := strings.Cut(raw, ":"); ok && strings.TrimSpace(ak) != "" && strings.TrimSpace(sk) != "" {
			return strings.TrimSpace(ak), strings.TrimSpace(sk), nil
		}
		return "", "", fmt.Errorf("s3 profile %q env %s malformed credentials format: %w", profileName, varName, ErrPermission)
	}

	ak := firstNonEmptyEnv(varName+"_ACCESS_KEY_ID", varName+"_ACCESS_KEY")
	sk := firstNonEmptyEnv(varName+"_SECRET_ACCESS_KEY", varName+"_SECRET_KEY")
	if ak != "" && sk != "" {
		return ak, sk, nil
	}
	return "", "", fmt.Errorf("s3 profile %q credentials_ref %q resolved empty: %w", profileName, trimmed, ErrPermission)
}

func resolveGDriveProfileConfig(
	name string,
	prof ProfileConfig,
	base *GDriveConfig,
	httpClient *http.Client,
	fallbackRcloneConf string,
) (GDriveConfig, error) {
	out := GDriveConfig{
		RemoteAlias:   name,
		BaseURL:       prof.BaseURL,
		UploadBaseURL: prof.UploadBaseURL,
		RootFolderID:  prof.RootFolderID,
	}
	if base != nil {
		if out.HTTPClient == nil {
			out.HTTPClient = base.HTTPClient
		}
		if out.BaseURL == "" {
			out.BaseURL = base.BaseURL
		}
		if out.UploadBaseURL == "" {
			out.UploadBaseURL = base.UploadBaseURL
		}
		out.ResumableChunkSize = base.ResumableChunkSize
		out.RetryInitialDelay = base.RetryInitialDelay
		out.RetryMaxDelay = base.RetryMaxDelay
		out.FileCacheTTL = base.FileCacheTTL
	}
	if out.HTTPClient == nil {
		out.HTTPClient = httpClient
	}

	ts, rootID, err := resolveGDriveProfileTokenSource(name, prof, fallbackRcloneConf)
	if err != nil {
		return GDriveConfig{}, err
	}
	if oauthTS, ok := ts.(*OAuth2TokenSource); ok && oauthTS != nil && out.HTTPClient != nil {
		oauthTS.HTTPClient = out.HTTPClient
	}
	out.TokenSource = ts
	if out.RootFolderID == "" && rootID != "" {
		out.RootFolderID = rootID
	}
	return out, nil
}

func resolveGDriveProfileTokenSource(name string, prof ProfileConfig, fallbackRcloneConf string) (TokenSource, string, error) {
	if prof.TokenSource != nil {
		return prof.TokenSource, prof.RootFolderID, nil
	}
	if prof.CredentialsRef != "" {
		return resolveGDriveCredentialsRef(name, prof, fallbackRcloneConf)
	}
	if prof.RcloneConf != "" {
		remote := prof.RcloneRemote
		if remote == "" {
			remote = name
		}
		return LoadRcloneGDriveToken(prof.RcloneConf, remote)
	}
	if len(prof.Token) > 0 && !bytes.Equal(bytes.TrimSpace(prof.Token), []byte("null")) {
		parsedTS, err := ParseGDriveTokenJSON(string(prof.Token))
		if err != nil {
			return nil, "", fmt.Errorf("gdrive profile %q token: %w", name, err)
		}
		if parsedTS.ClientID == "" && prof.ClientID != "" {
			parsedTS.ClientID = prof.ClientID
		}
		if parsedTS.ClientSecret == "" && prof.ClientSecret != "" {
			parsedTS.ClientSecret = prof.ClientSecret
		}
		if parsedTS.TokenURL == "" && prof.TokenURL != "" {
			parsedTS.TokenURL = prof.TokenURL
		}
		return parsedTS, prof.RootFolderID, nil
	}
	if prof.RefreshToken != "" {
		var expiry time.Time
		if prof.Expiry != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, prof.Expiry); err == nil {
				expiry = parsed.UTC()
			}
		}
		return &OAuth2TokenSource{
			Expiry:       expiry,
			ClientID:     prof.ClientID,
			ClientSecret: prof.ClientSecret,
			RefreshToken: prof.RefreshToken,
			AccessToken:  prof.AccessToken,
			TokenURL:     prof.TokenURL,
		}, prof.RootFolderID, nil
	}
	if prof.AccessToken != "" {
		return StaticToken(prof.AccessToken), prof.RootFolderID, nil
	}
	return nil, "", fmt.Errorf("gdrive profile %q missing credentials: %w", name, ErrPermission)
}

func resolveGDriveCredentialsRef(name string, prof ProfileConfig, fallbackRcloneConf string) (TokenSource, string, error) {
	ref := strings.TrimSpace(prof.CredentialsRef)
	switch {
	case strings.HasPrefix(ref, credRefEnvPrefix):
		varName := strings.TrimSpace(strings.TrimPrefix(ref, credRefEnvPrefix))
		if !reEnvVarName.MatchString(varName) {
			return nil, "", fmt.Errorf("gdrive profile %q invalid env credentials_ref %q: %w", name, ref, ErrPermission)
		}
		val := strings.TrimSpace(os.Getenv(varName))
		if val == "" {
			return nil, "", fmt.Errorf("gdrive profile %q credentials_ref %q resolved empty: %w", name, ref, ErrPermission)
		}
		if strings.HasPrefix(val, "{") {
			ts, err := ParseGDriveTokenJSON(val)
			if err != nil {
				return nil, "", fmt.Errorf("gdrive profile %q parse env %s json: %w", name, varName, err)
			}
			if ts.ClientID == "" && prof.ClientID != "" {
				ts.ClientID = prof.ClientID
			}
			if ts.ClientSecret == "" && prof.ClientSecret != "" {
				ts.ClientSecret = prof.ClientSecret
			}
			return ts, prof.RootFolderID, nil
		}
		return StaticToken(val), prof.RootFolderID, nil

	case strings.HasPrefix(ref, credRefRclonePrefix):
		spec := strings.TrimSpace(strings.TrimPrefix(ref, credRefRclonePrefix))
		confPath := prof.RcloneConf
		remote := prof.RcloneRemote
		if left, right, hasHash := strings.Cut(spec, "#"); hasHash {
			confPath = strings.TrimSpace(left)
			remote = strings.TrimSpace(right)
		} else if spec != "" {
			remote = spec
		}
		if confPath == "" {
			confPath = strings.TrimSpace(fallbackRcloneConf)
		}
		if remote == "" {
			remote = name
		}
		return LoadRcloneGDriveToken(confPath, remote)

	default:
		return nil, "", fmt.Errorf("gdrive profile %q unsupported credentials_ref %q: %w", name, ref, ErrPermission)
	}
}
