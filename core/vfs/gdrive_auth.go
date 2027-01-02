package vfs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type invalidatingTokenSource interface {
	Invalidate()
}

// TokenSource yields a valid OAuth2 bearer access token.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// StaticToken is a TokenSource returning a fixed bearer access token.
type StaticToken string

// Token implements TokenSource.
func (s StaticToken) Token(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("static token context: %w", err)
	}
	if strings.TrimSpace(string(s)) == "" {
		return "", fmt.Errorf("empty google drive token: %w", ErrPermission)
	}
	return string(s), nil
}

// OAuth2TokenSource refreshes a Google Drive OAuth2 access token using a refresh token.
type OAuth2TokenSource struct {
	Expiry       time.Time
	HTTPClient   *http.Client
	TokenURL     string
	ClientID     string
	ClientSecret string
	RefreshToken string
	AccessToken  string
	mu           sync.Mutex
}

// Invalidate clears the cached OAuth2 access token so the next Token call refreshes it.
func (ts *OAuth2TokenSource) Invalidate() {
	if ts == nil {
		return
	}
	ts.mu.Lock()
	ts.AccessToken = ""
	ts.Expiry = time.Time{}
	ts.mu.Unlock()
}

// Token implements TokenSource, refreshing the access token when expired or missing.
func (ts *OAuth2TokenSource) Token(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("oauth2 token context: %w", err)
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()

	now := time.Now().UTC()
	if ts.AccessToken != "" && (ts.Expiry.IsZero() || now.Add(gdriveTokenRefreshSkew).Before(ts.Expiry)) {
		return ts.AccessToken, nil
	}
	if strings.TrimSpace(ts.RefreshToken) == "" {
		return "", fmt.Errorf("missing google drive refresh token: %w", ErrPermission)
	}
	tokenURL := strings.TrimSpace(ts.TokenURL)
	if tokenURL == "" {
		tokenURL = defaultGoogleTokenURL
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", ts.RefreshToken)
	if ts.ClientID != "" {
		form.Set("client_id", ts.ClientID)
	}
	if ts.ClientSecret != "" {
		form.Set("client_secret", ts.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("oauth2 refresh request: %w", err)
	}
	req.Header.Set(headerContentType, "application/x-www-form-urlencoded")

	client := ts.HTTPClient
	if client == nil {
		client = newDefaultStreamingHTTPClient()
	}
	resp, err := client.Do(req) //nolint:gosec // tokenURL is validated via netguard streaming client
	if err != nil {
		return "", fmt.Errorf("oauth2 refresh call: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, gdriveMaxJSONLimit))
	if err != nil {
		return "", fmt.Errorf("oauth2 refresh read: %w", err)
	}
	if resp.StatusCode >= 300 {
		return "", mapHTTPStatusError("oauth2 refresh", "token", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("oauth2 refresh parse: %w", err)
	}
	if parsed.AccessToken == "" {
		return "", fmt.Errorf("oauth2 refresh returned empty access token: %w", ErrPermission)
	}
	ts.AccessToken = parsed.AccessToken
	if parsed.ExpiresIn > 0 {
		ts.Expiry = now.Add(time.Duration(parsed.ExpiresIn) * time.Second)
	} else {
		ts.Expiry = now.Add(50 * time.Minute)
	}
	return ts.AccessToken, nil
}

type rcloneTokenPayload struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	Expiry       string `json:"expiry"`
}

// LoadRcloneGDriveToken loads a Google Drive TokenSource from an rclone.conf INI file.
func LoadRcloneGDriveToken(confPath, remoteName string) (*OAuth2TokenSource, string, error) {
	cleaned := strings.TrimSpace(confPath)
	if cleaned == "" {
		return nil, "", fmt.Errorf("empty rclone config path: %w", ErrInvalidPath)
	}
	f, err := os.Open(cleaned) //nolint:gosec // caller-specified config path
	if err != nil {
		return nil, "", fmt.Errorf("open rclone config %q: %w", cleaned, err)
	}
	defer func() { _ = f.Close() }()
	return ParseRcloneGDriveConfig(f, remoteName)
}

// ParseRcloneGDriveConfig parses an rclone INI configuration for a Google Drive remote
// and returns an OAuth2TokenSource plus an optional root_folder_id.
func ParseRcloneGDriveConfig(r io.Reader, remoteName string) (*OAuth2TokenSource, string, error) {
	if r == nil {
		return nil, "", fmt.Errorf("nil rclone reader: %w", ErrInvalidPath)
	}
	targetRemote := strings.TrimSpace(remoteName)
	sections := make(map[string]map[string]string)
	var sectionOrder []string
	current := ""

	scanner := bufio.NewScanner(io.LimitReader(r, gdriveMaxRcloneLimit))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = strings.TrimSpace(line[1 : len(line)-1])
			if _, exists := sections[current]; !exists {
				sections[current] = make(map[string]string)
				sectionOrder = append(sectionOrder, current)
			}
			continue
		}
		if current == "" {
			continue
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		sections[current][k] = v
	}
	if err := scanner.Err(); err != nil {
		return nil, "", fmt.Errorf("scan rclone config: %w", err)
	}

	var chosen map[string]string
	if targetRemote != "" {
		chosen = sections[targetRemote]
	} else {
		for _, name := range sectionOrder {
			if sections[name]["type"] == "drive" {
				chosen = sections[name]
				break
			}
		}
	}
	if chosen == nil {
		return nil, "", fmt.Errorf("rclone drive remote %q: %w", targetRemote, ErrNotFound)
	}

	rawToken := chosen["token"]
	if rawToken == "" {
		return nil, "", fmt.Errorf("rclone drive remote missing token: %w", ErrPermission)
	}
	var tok rcloneTokenPayload
	if err := json.Unmarshal([]byte(rawToken), &tok); err != nil {
		return nil, "", fmt.Errorf("parse rclone token json: %w", err)
	}
	var expiry time.Time
	if tok.Expiry != "" {
		if parsed, pErr := time.Parse(time.RFC3339Nano, tok.Expiry); pErr == nil {
			expiry = parsed.UTC()
		}
	}
	ts := &OAuth2TokenSource{
		Expiry:       expiry,
		ClientID:     chosen["client_id"],
		ClientSecret: chosen["client_secret"],
		RefreshToken: tok.RefreshToken,
		AccessToken:  tok.AccessToken,
	}
	return ts, chosen["root_folder_id"], nil
}

// ParseGDriveTokenJSON parses a JSON OAuth2 token payload (with optional client_id/secret).
func ParseGDriveTokenJSON(rawJSON string) (*OAuth2TokenSource, error) {
	var payload struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		TokenURL     string `json:"token_url"`
		Expiry       string `json:"expiry"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &payload); err != nil {
		return nil, fmt.Errorf("parse gdrive token json: %w", err)
	}
	var expiry time.Time
	if payload.Expiry != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, payload.Expiry); err == nil {
			expiry = parsed.UTC()
		}
	}
	return &OAuth2TokenSource{
		Expiry:       expiry,
		TokenURL:     payload.TokenURL,
		ClientID:     payload.ClientID,
		ClientSecret: payload.ClientSecret,
		RefreshToken: payload.RefreshToken,
		AccessToken:  payload.AccessToken,
	}, nil
}

// GDriveAccountEntry holds parsed credentials and optional root folder ID for a named Google Drive account.
type GDriveAccountEntry struct {
	TokenSource  TokenSource
	RootFolderID string
}

type gdriveAccountJSON struct {
	AccessToken  string          `json:"access_token,omitempty"`
	RefreshToken string          `json:"refresh_token,omitempty"`
	ClientID     string          `json:"client_id,omitempty"`
	ClientSecret string          `json:"client_secret,omitempty"`
	TokenURL     string          `json:"token_url,omitempty"`
	Expiry       string          `json:"expiry,omitempty"`
	RootFolderID string          `json:"root_folder_id,omitempty"`
	Token        json.RawMessage `json:"token,omitempty"`
}

// ValidateGDriveAlias verifies that a Google Drive account alias is a safe identifier
// ([a-zA-Z0-9_-]{1,64}) containing no email symbols, credentials, or path separators.
func ValidateGDriveAlias(alias string) error {
	if alias == "" || len(alias) > 64 {
		return fmt.Errorf("gdrive account alias %q must be 1..64 chars: %w", alias, ErrInvalidPath)
	}
	for i := 0; i < len(alias); i++ {
		c := alias[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '_' && c != '-' {
			return fmt.Errorf("gdrive account alias %q contains invalid character %q: %w", alias, c, ErrInvalidPath)
		}
	}
	return nil
}

// ParseGDriveAccountsJSON parses a JSON map of named Google Drive accounts
// (e.g., from VFS_GDRIVE_ACCOUNTS_JSON) into per-alias credentials.
func ParseGDriveAccountsJSON(rawJSON string) (map[string]GDriveAccountEntry, error) {
	trimmed := strings.TrimSpace(rawJSON)
	if trimmed == "" {
		return nil, fmt.Errorf("empty gdrive accounts json: %w", ErrPermission)
	}
	var rawMap map[string]*gdriveAccountJSON
	if err := json.Unmarshal([]byte(trimmed), &rawMap); err != nil {
		return nil, fmt.Errorf("parse gdrive accounts json: %w", err)
	}
	accounts := make(map[string]GDriveAccountEntry, len(rawMap))
	for alias, entry := range rawMap {
		if entry == nil {
			return nil, fmt.Errorf("gdrive account %q entry is null: %w", alias, ErrPermission)
		}
		if err := ValidateGDriveAlias(alias); err != nil {
			return nil, err
		}
		var ts TokenSource
		if len(entry.Token) > 0 && string(bytes.TrimSpace(entry.Token)) != "null" {
			parsedTS, err := ParseGDriveTokenJSON(string(entry.Token))
			if err != nil {
				return nil, fmt.Errorf("gdrive account %q token: %w", alias, err)
			}
			if parsedTS.ClientID == "" && entry.ClientID != "" {
				parsedTS.ClientID = entry.ClientID
			}
			if parsedTS.ClientSecret == "" && entry.ClientSecret != "" {
				parsedTS.ClientSecret = entry.ClientSecret
			}
			if parsedTS.TokenURL == "" && entry.TokenURL != "" {
				parsedTS.TokenURL = entry.TokenURL
			}
			ts = parsedTS
		} else if entry.RefreshToken != "" {
			var expiry time.Time
			if entry.Expiry != "" {
				if parsed, pErr := time.Parse(time.RFC3339Nano, entry.Expiry); pErr == nil {
					expiry = parsed.UTC()
				}
			}
			ts = &OAuth2TokenSource{
				Expiry:       expiry,
				ClientID:     entry.ClientID,
				ClientSecret: entry.ClientSecret,
				RefreshToken: entry.RefreshToken,
				AccessToken:  entry.AccessToken,
				TokenURL:     entry.TokenURL,
			}
		} else if tok := strings.TrimSpace(entry.AccessToken); tok != "" {
			ts = StaticToken(tok)
		} else {
			return nil, fmt.Errorf("gdrive account %q missing token or access_token: %w", alias, ErrPermission)
		}
		accounts[alias] = GDriveAccountEntry{
			TokenSource:  ts,
			RootFolderID: strings.TrimSpace(entry.RootFolderID),
		}
	}
	return accounts, nil
}
