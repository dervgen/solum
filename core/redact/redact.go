// Package redact scrubs secrets, credentials, tokens, passphrases, and PEM
// private keys from strings, JSON payloads, maps, and HTTP headers.
package redact

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

const redactedMarker = "[REDACTED]"

const sensitiveKeyPattern = `(?:(?:[a-z0-9_-]*[_-])?(?:access_token|refresh_token|id_token|client_secret|oauth_hmac_secret|hmac_secret_b64|hmac_secret|owner_passphrase|passphrase|password|api[_-]key|device[_-]code|auth[_-]key|database[_-]url|connection[_-]string|secret[_-]key|signing_key|encryption_key|client_key|session_key|secret|token|private_key|private_key_pem|aws_secret_access_key|credentials_json|cookie_secret|key_encryption_key|master_key|authorization|set-cookie|cookie|code_verifier|csrf|ticket|accesstoken|refreshtoken|idtoken|clientsecret|apikey|xapikey|privatetoken|devicecode|authkey|databaseurl|connectionstring|privatekey|codeverifier|masterkey|keyencryptionkey)|(?:github|api|git)_pat|pat)`

var (
	reGitHubToken           = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{8,}\b`)
	reGitHubPAT             = regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{12,}\b`)
	rePluginVendorToken     = regexp.MustCompile(`\b(?:(?:figd|msy)_[A-Za-z0-9_-]{12,}|tsk_[A-Za-z0-9-]{20,})\b`)
	reDSNUserinfo           = regexp.MustCompile(`(?i)\b((?:postgres(?:ql)?|mysql|rediss?|mongodb(?:\+srv)?|amqps?)://)[^:@/\s"']*:[^@/\s"']*@`)
	reGoogleADCToken        = regexp.MustCompile(`\b(?:ya29\.[A-Za-z0-9\-._~+/]+=*|1(?://|%2[fF]%2[fF])[A-Za-z0-9\-._~+/]{12,})`)
	reJWT                   = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reGoogleAPIKey          = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)
	reSKSecretKey           = regexp.MustCompile(`\b(?:sk|rk)[-_](?:proj-|ant-|live[_-]|test[_-])?[A-Za-z0-9_-]{20,}\b`)
	rePlatformPAT           = regexp.MustCompile(`\b(?:glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|AGE-SECRET-KEY-1[0-9A-Z]{20,})\b`)
	reAWSAccessKeyID        = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reSlackToken            = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)
	reGitAccessToken        = regexp.MustCompile(`(?i)((?:x-access-token|oauth2)|https?://[^:/\s@?#]+):[^@\s/]+@`)
	reURLSingleUserinfo     = regexp.MustCompile(`(?i)(https?://)[^:/\s@?#]+@`)
	reAuthBearer            = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*`)
	reAuthBasic             = regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/=]+`)
	reSensitiveCookieHeader = regexp.MustCompile(`(?i)\b((?:Cookie|Set-Cookie)\s*:\s*)(?:(?:[-A-Za-z0-9!#$%&'*+.^_|~]+=(?:\\"(?:\\\\.|[^"\\])*\\"|"(?:\\.|[^"\r\n])*"|'(?:\\.|[^'\r\n])*'|[^;\s}"']+)|[^;\r\n}"']+)(?:\s*;\s*(?:[-A-Za-z0-9!#$%&'*+.^_|~]+=(?:\\"(?:\\\\.|[^"\\])*\\"|"(?:\\.|[^"\r\n])*"|'(?:\\.|[^'\r\n])*'|[^;\s}"']+)|[^;\r\n}"']+))*|\\"(?:\\\\.|[^"\\])*\\"|"(?:\\.|[^"\r\n])*"|'(?:\\.|[^'\r\n])*')`)
	reSensitiveHeader       = regexp.MustCompile(`(?i)\b((?:Authorization|X-Api-Key|Private-Token|X-Auth-Token|X-Access-Token|X-Gitlab-Token|X-Csrf-Token|X-Forwarded-Authorization|Proxy-Authorization)\s*:\s*)(?:\\"(?:\\\\.|[^"\\])*\\"|"(?:\\.|[^"\r\n])*"|'(?:\\.|[^'\r\n])*'|[A-Za-z]+\s+[A-Za-z0-9._-]+="(?:\\.|[^"\r\n])*"(?:\s*,\s*[A-Za-z0-9._-]+="(?:\\.|[^"\r\n])*")*|[^\r\n}"']+)`)
	reSensitiveQuery        = regexp.MustCompile(`(?i)([?&#](?:code|state)(?:=|%3d)|(?:^|[?&#\s;"',])` + sensitiveKeyPattern + `(?:=|%3d))([^&#\s"';]+)`)
	reSensitiveJSON         = regexp.MustCompile(`(?i)("` + sensitiveKeyPattern + `"\s*:\s*")([^"\\]*(?:\\.[^"\\]*)*)(")`)
	reSensitivePyDict       = regexp.MustCompile(`(?i)('` + sensitiveKeyPattern + `'\s*:\s*')([^'\\]*(?:\\.[^'\\]*)*)(')`)
	reSensitiveEscJSON      = regexp.MustCompile(`(?i)(\\"` + sensitiveKeyPattern + `\\"\s*:\s*\\")((?:\\\\.|[^\\"])*)(\\")`)
	rePEMPrivateKey         = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)`)
)

const (
	maxRedactorLiterals = 512
	maxRedactDepth      = 32
	sensitiveKeyPAT     = "pat"
)

var (
	normalizedSensitiveExact  map[string]struct{}
	normalizedSensitiveSuffix []string
)

func init() {
	normalizedSensitiveExact = make(map[string]struct{}, len(sensitiveMapKeys)+4)
	normalizedSensitiveSuffix = make([]string, 0, len(sensitiveMapKeys))
	for _, pat := range sensitiveMapKeys {
		normPat := strings.ReplaceAll(pat, "-", "_")
		if normPat == sensitiveKeyPAT {
			normalizedSensitiveExact[sensitiveKeyPAT] = struct{}{}
			normalizedSensitiveExact["github_pat"] = struct{}{}
			normalizedSensitiveExact["api_pat"] = struct{}{}
			normalizedSensitiveExact["git_pat"] = struct{}{}
			continue
		}
		normalizedSensitiveExact[normPat] = struct{}{}
		normalizedSensitiveSuffix = append(normalizedSensitiveSuffix, "_"+normPat)
	}
}

var sensitiveMapKeys = []string{
	"authorization",
	"cookie",
	"set-cookie",
	"token",
	"access_token",
	"refresh_token",
	"id_token",
	"secret",
	"client_secret",
	"oauth_hmac_secret",
	"hmac_secret",
	"hmac_secret_b64",
	"cookie_secret",
	"key_encryption_key",
	"master_key",
	"secret_key",
	"signing_key",
	"encryption_key",
	"client_key",
	"session_key",
	"csrf",
	"private_key",
	"private_key_pem",
	"aws_secret_access_key",
	"credentials_json",
	"ticket",
	"passphrase",
	"owner_passphrase",
	"password",
	"code_verifier",
	sensitiveKeyPAT,
	"api_key",
	"device_code",
	"auth_key",
	"database_url",
	"connection_string",
	"accesstoken",
	"refreshtoken",
	"idtoken",
	"clientsecret",
	"apikey",
	"xapikey",
	"privatetoken",
	"devicecode",
	"authkey",
	"databaseurl",
	"connectionstring",
	"privatekey",
	"codeverifier",
	"masterkey",
	"keyencryptionkey",
}

type secretGroup struct {
	key      string
	variants []string
}

// PatternRule defines an application-supplied regular-expression redaction rule.
// When Replacement is empty, matches are replaced with "[REDACTED]".
type PatternRule struct {
	Pattern     *regexp.Regexp
	Replacement string
}

// Redactor scrubs credentials, tokens, passphrases, and PEM private keys from logs and telemetry payloads.
type Redactor struct {
	pinned   []string
	groups   []secretGroup
	literals []string
	patterns []PatternRule
	mu       sync.RWMutex
}

// RegisterPatterns appends custom compiled regular-expression redaction rules to r.
// Nil patterns are ignored. Replacement defaults to "[REDACTED]" when empty.
func (r *Redactor) RegisterPatterns(rules ...PatternRule) {
	if r == nil || len(rules) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make([]PatternRule, len(r.patterns), len(r.patterns)+len(rules))
	copy(next, r.patterns)
	added := false
	for _, rule := range rules {
		if rule.Pattern == nil {
			continue
		}
		if rule.Replacement == "" {
			rule.Replacement = redactedMarker
		}
		next = append(next, rule)
		added = true
	}
	if added {
		r.patterns = next
	}
}

// NewRedactor constructs a Redactor preloaded with any pinned startup secret literals.
func NewRedactor(secrets ...string) *Redactor {
	r := &Redactor{}
	for _, s := range secrets {
		r.PinSecret(s)
	}
	return r
}

func buildSecretCandidates(secret string) (string, []string) {
	trimmed := strings.TrimSpace(secret)
	if len(trimmed) < 6 {
		return "", nil
	}
	candidates := []string{trimmed}
	add := func(v string) {
		if len(v) >= 6 && !slices.Contains(candidates, v) {
			candidates = append(candidates, v)
		}
	}
	if escaped := url.QueryEscape(trimmed); escaped != trimmed {
		add(escaped)
	}
	if strings.ContainsAny(trimmed, "\n\r\"\\/=") {
		jsonEsc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`).Replace(trimmed)
		if jsonEsc != trimmed {
			add(jsonEsc)
		}
		jsonEscFull := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "/", `\/`, "=", `\u003d`).Replace(trimmed)
		if jsonEscFull != trimmed {
			add(jsonEscFull)
		}
		if slashEsc := strings.ReplaceAll(trimmed, "/", `\/`); slashEsc != trimmed {
			add(slashEsc)
		}
		if eqEsc := strings.ReplaceAll(trimmed, "=", `\u003d`); eqEsc != trimmed {
			add(eqEsc)
		}
	}
	b64Git := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + trimmed))
	if len(b64Git) >= 12 {
		add(b64Git)
	}
	return trimmed, candidates
}

// PinSecret registers a startup/bootstrap secret literal that is never evicted by dynamic rotations.
func (r *Redactor) PinSecret(secret string) {
	if r == nil {
		return
	}
	_, candidates := buildSecretCandidates(secret)
	if len(candidates) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	for _, cand := range candidates {
		if !slices.Contains(r.pinned, cand) {
			r.pinned = append(r.pinned, cand)
			changed = true
		}
	}
	if changed {
		r.rebuildLiteralsLocked()
	}
}

// RegisterSecret adds a non-trivial runtime secret literal (>= 6 bytes) and its encoded variants.
// Dynamic secrets are evicted atomically per logical secret in LRU/FIFO order once variant count exceeds maxRedactorLiterals.
func (r *Redactor) RegisterSecret(secret string) {
	if r == nil {
		return
	}
	key, candidates := buildSecretCandidates(secret)
	if len(candidates) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// Skip dynamic FIFO insertion when every variant is already permanently covered by pinned secrets.
	allPinned := true
	for _, cand := range candidates {
		if !slices.Contains(r.pinned, cand) {
			allPinned = false
			break
		}
	}
	if allPinned {
		return
	}
	// Refresh recency if already registered as a dynamic secret.
	for i, g := range r.groups {
		if g.key == key {
			if i == len(r.groups)-1 {
				return
			}
			r.groups = append(append(slices.Clone(r.groups[:i]), r.groups[i+1:]...), g)
			return
		}
	}
	totalDynamic := 0
	for _, g := range r.groups {
		totalDynamic += len(g.variants)
	}
	for totalDynamic+len(candidates) > maxRedactorLiterals && len(r.groups) > 0 {
		totalDynamic -= len(r.groups[0].variants)
		r.groups = r.groups[1:]
	}
	r.groups = append(r.groups, secretGroup{key: key, variants: candidates})
	r.rebuildLiteralsLocked()
}

func (r *Redactor) rebuildLiteralsLocked() {
	next := make([]string, 0, len(r.pinned)+len(r.groups)*2)
	seen := make(map[string]struct{}, len(r.pinned)+len(r.groups)*2)
	for _, p := range r.pinned {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			next = append(next, p)
		}
	}
	for _, g := range r.groups {
		for _, v := range g.variants {
			if _, ok := seen[v]; !ok {
				seen[v] = struct{}{}
				next = append(next, v)
			}
		}
	}
	sort.Slice(next, func(i, j int) bool {
		if len(next[i]) != len(next[j]) {
			return len(next[i]) > len(next[j])
		}
		return next[i] < next[j]
	})
	// Copy-on-write slice swap lets RedactString snapshot r.literals under RLock and iterate outside the lock.
	r.literals = next
}

// RedactString replaces secret patterns and registered literal secrets in s.
func (r *Redactor) RedactString(s string) string {
	if s == "" {
		return ""
	}
	out := s
	out = rePEMPrivateKey.ReplaceAllString(out, redactedMarker)
	out = reGitHubPAT.ReplaceAllString(out, "github_pat_"+redactedMarker)
	out = reGitHubToken.ReplaceAllString(out, redactedMarker)
	out = rePluginVendorToken.ReplaceAllString(out, redactedMarker)
	out = reDSNUserinfo.ReplaceAllString(out, "${1}"+redactedMarker+"@")
	out = reGoogleADCToken.ReplaceAllString(out, redactedMarker)
	out = reJWT.ReplaceAllString(out, redactedMarker)
	out = reGoogleAPIKey.ReplaceAllString(out, redactedMarker)
	out = reSKSecretKey.ReplaceAllString(out, redactedMarker)
	out = rePlatformPAT.ReplaceAllString(out, redactedMarker)
	out = reAWSAccessKeyID.ReplaceAllString(out, redactedMarker)
	out = reSlackToken.ReplaceAllString(out, redactedMarker)
	out = reGitAccessToken.ReplaceAllString(out, "${1}:"+redactedMarker+"@")
	out = reURLSingleUserinfo.ReplaceAllString(out, "${1}"+redactedMarker+"@")
	out = reAuthBearer.ReplaceAllString(out, "Bearer "+redactedMarker)
	out = reAuthBasic.ReplaceAllString(out, "Basic "+redactedMarker)
	out = reSensitiveCookieHeader.ReplaceAllString(out, "${1}"+redactedMarker)
	out = reSensitiveHeader.ReplaceAllString(out, "${1}"+redactedMarker)
	out = reSensitiveQuery.ReplaceAllString(out, "${1}"+redactedMarker)
	out = reSensitiveJSON.ReplaceAllString(out, "${1}"+redactedMarker+"${3}")
	out = reSensitivePyDict.ReplaceAllString(out, "${1}"+redactedMarker+"${3}")
	out = reSensitiveEscJSON.ReplaceAllString(out, "${1}"+redactedMarker+"${3}")

	if r != nil {
		r.mu.RLock()
		lits := r.literals
		pats := r.patterns
		r.mu.RUnlock()
		for _, rule := range pats {
			out = rule.Pattern.ReplaceAllString(out, rule.Replacement)
		}
		for _, lit := range lits {
			if strings.Contains(out, lit) {
				out = strings.ReplaceAll(out, lit, redactedMarker)
			}
		}
	}
	return out
}

// normalizeKeyForSensitivity folds hyphens and camelCase boundaries into snake_case lowercase.
func normalizeKeyForSensitivity(key string) string {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed) + 4)
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c == '-' || c == '.' || c == ' ' {
			if b.Len() > 0 && b.String()[b.Len()-1] != '_' {
				b.WriteByte('_')
			}
			continue
		}
		if c >= 'A' && c <= 'Z' {
			if i > 0 {
				prev := trimmed[i-1]
				prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
				nextLower := i+1 < len(trimmed) && trimmed[i+1] >= 'a' && trimmed[i+1] <= 'z'
				prevUpper := prev >= 'A' && prev <= 'Z'
				if (prevLowerOrDigit || (prevUpper && nextLower)) && b.Len() > 0 && b.String()[b.Len()-1] != '_' {
					b.WriteByte('_')
				}
			}
			b.WriteByte(c + ('a' - 'A'))
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// IsSensitiveKey reports whether a map or log attribute key should always be masked.
func IsSensitiveKey(key string) bool {
	norm := normalizeKeyForSensitivity(key)
	if norm == "" {
		return false
	}
	if _, ok := normalizedSensitiveExact[norm]; ok {
		return true
	}
	for _, suffix := range normalizedSensitiveSuffix {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

// RedactAny deep-copies and redacts strings, slices, and maps.
func (r *Redactor) RedactAny(v any) any {
	return r.redactAnyDepth(v, 0)
}

func (r *Redactor) redactAnyDepth(v any, depth int) any {
	if depth >= maxRedactDepth {
		return redactedMarker
	}
	switch val := v.(type) {
	case nil:
		return nil
	case string:
		return r.RedactString(val)
	case []byte:
		return r.RedactString(string(val))
	case json.RawMessage:
		return json.RawMessage(r.RedactString(string(val)))
	case error:
		return r.RedactString(val.Error())
	case []string:
		out := make([]string, len(val))
		for i, item := range val {
			out[i] = r.RedactString(item)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = r.redactAnyDepth(item, depth+1)
		}
		return out
	case []map[string]any:
		out := make([]map[string]any, len(val))
		for i, m := range val {
			if m == nil {
				continue
			}
			cp := make(map[string]any, len(m))
			for k, item := range m {
				if IsSensitiveKey(k) {
					cp[k] = redactedMarker
				} else {
					cp[k] = r.redactAnyDepth(item, depth+1)
				}
			}
			out[i] = cp
		}
		return out
	case []map[string]string:
		out := make([]map[string]string, len(val))
		for i, m := range val {
			if m == nil {
				continue
			}
			cp := make(map[string]string, len(m))
			for k, item := range m {
				if IsSensitiveKey(k) {
					cp[k] = redactedMarker
				} else {
					cp[k] = r.RedactString(item)
				}
			}
			out[i] = cp
		}
		return out
	case map[string][]string:
		out := make(map[string][]string, len(val))
		for k, items := range val {
			if IsSensitiveKey(k) {
				red := make([]string, len(items))
				for i := range red {
					red[i] = redactedMarker
				}
				out[k] = red
			} else {
				cp := make([]string, len(items))
				for i, item := range items {
					cp[i] = r.RedactString(item)
				}
				out[k] = cp
			}
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(val))
		for k, item := range val {
			if IsSensitiveKey(k) {
				out[k] = redactedMarker
			} else {
				out[k] = r.RedactString(item)
			}
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			if IsSensitiveKey(k) {
				out[k] = redactedMarker
			} else {
				out[k] = r.redactAnyDepth(item, depth+1)
			}
		}
		return out
	case fmt.Stringer:
		return r.RedactString(val.String())
	default:
		rv := reflect.ValueOf(v)
		switch rv.Kind() {
		case reflect.Bool,
			reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
			reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
			reflect.Float32, reflect.Float64:
			return v
		default:
			if raw, err := json.Marshal(v); err == nil {
				var generic any
				if uErr := json.Unmarshal(raw, &generic); uErr == nil && generic != nil {
					switch generic.(type) {
					case map[string]any, []any, string:
						return r.redactAnyDepth(generic, depth+1)
					}
				}
			}
			return r.RedactString(fmt.Sprintf("%v", v))
		}
	}
}
