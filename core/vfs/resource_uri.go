package vfs

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Sentinel errors aligned with the unified ResourceURI v1 grammar (RFC 0169).
// ErrUnsupportedScheme is shared with the vfs package.
var (
	ErrInvalidURI          = errors.New("vfs: invalid resource uri")
	ErrEmbeddedCredentials = errors.New("vfs: embedded credentials forbidden")
	ErrInvalidProfile      = errors.New("vfs: invalid profile")
	ErrProfileNotAllowed   = errors.New("vfs: profile not allowed for scheme")
	ErrPathTraversal       = errors.New("vfs: path traversal forbidden")
	ErrEncodedTraversal    = errors.New("vfs: encoded traversal forbidden")
	ErrControlChar         = errors.New("vfs: control character forbidden")
	ErrInvalidFragment     = errors.New("vfs: invalid fragment")
	ErrInvalidSelector     = errors.New("vfs: invalid selector")
	ErrMissingContainer    = errors.New("vfs: missing container")
	ErrInvalidContainer    = errors.New("vfs: invalid container")
)

type containerMode uint8

const (
	containerNone containerMode = iota
	containerRequired
	containerEmptyOrLocalhost
	containerHostPort
)

type resourceSchemeSpec struct {
	cMode          containerMode
	allowProfile   bool
	allowRevision  bool
	passthroughRaw bool
}

var resourceSchemeRegistry = map[string]resourceSchemeSpec{
	"s3":     {cMode: containerRequired, allowProfile: true, allowRevision: true},
	"gdrive": {cMode: containerNone, allowProfile: true, allowRevision: false},
	"vault":  {cMode: containerNone, allowProfile: true, allowRevision: true},
	"smb":    {cMode: containerRequired, allowProfile: true, allowRevision: false},
	"file":   {cMode: containerEmptyOrLocalhost, allowProfile: false, allowRevision: false},
	"https":  {cMode: containerHostPort, allowProfile: false, allowRevision: false, passthroughRaw: true},
	"http":   {cMode: containerHostPort, allowProfile: false, allowRevision: false, passthroughRaw: true},
	"assets": {cMode: containerNone, allowProfile: false, allowRevision: true},
	"engine": {cMode: containerNone, allowProfile: false, allowRevision: false},
	"cas":    {cMode: containerNone, allowProfile: false, allowRevision: false},
	"mem":    {cMode: containerNone, allowProfile: false, allowRevision: false},
	"opfs":   {cMode: containerNone, allowProfile: false, allowRevision: false},
	"idb":    {cMode: containerNone, allowProfile: false, allowRevision: false},
}

var (
	reResourceScheme   = regexp.MustCompile(`^[a-z][a-z0-9+.-]{1,15}$`)
	reResourceProfile  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	reResourceRevision = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	reSelectorKey      = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	reSelectorVal      = regexp.MustCompile(`^[A-Za-z0-9_.,:/+-]{1,256}$`)
	reEncodedTraverse  = regexp.MustCompile(`(?i)%(?:25)*(?:00|2e|2f|5c)`)
	sensitiveQueryKeys = map[string]struct{}{
		"access_token":         {},
		"awsaccesskeyid":       {},
		"secret":               {},
		"sig":                  {},
		"signature":            {},
		"token":                {},
		"x-amz-credential":     {},
		"x-amz-security-token": {},
		"x-amz-signature":      {},
		"x-goog-credential":    {},
		"x-goog-signature":     {},
	}
)

// ResourceURI is the 7-field normalized unified ResourceURI v1 AST:
// <scheme>://[@<profile>/][<container>/]<path>[@<rev>][?<selectors>][#/<subpath>].
type ResourceURI struct {
	Query     map[string]string `json:"query"`
	Scheme    string            `json:"scheme"`
	Profile   string            `json:"profile"`
	Container string            `json:"container"`
	Path      string            `json:"path"`
	Revision  string            `json:"revision"`
	Fragment  string            `json:"fragment"`
	rawQuery  string
}

// ParseResourceURI parses and strictly validates raw according to ResourceURI v1.
func ParseResourceURI(raw string) (ResourceURI, error) {
	if raw == "" {
		return ResourceURI{}, fmt.Errorf("%w: empty input", ErrInvalidURI)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return ResourceURI{}, fmt.Errorf("%w: byte 0x%02x at offset %d", ErrControlChar, raw[i], i)
		}
	}

	schemeEnd := strings.Index(raw, "://")
	if schemeEnd <= 0 {
		return ResourceURI{}, fmt.Errorf("%w: missing scheme separator in %q", ErrUnsupportedScheme, RedactURL(raw))
	}
	scheme := strings.ToLower(raw[:schemeEnd])
	if !reResourceScheme.MatchString(scheme) {
		return ResourceURI{}, fmt.Errorf("%w: malformed scheme %q", ErrUnsupportedScheme, scheme)
	}
	spec, ok := resourceSchemeRegistry[scheme]
	if !ok {
		return ResourceURI{}, fmt.Errorf("%w: %q is not a registered ResourceURI v1 scheme", ErrUnsupportedScheme, scheme)
	}

	rest := raw[schemeEnd+3:]

	var fragment string
	if hashIdx := strings.IndexByte(rest, '#'); hashIdx >= 0 {
		rawFrag := rest[hashIdx+1:]
		rest = rest[:hashIdx]
		if reEncodedTraverse.MatchString(rawFrag) {
			return ResourceURI{}, fmt.Errorf("%w: encoded traversal in fragment", ErrEncodedTraversal)
		}
		cleanFrag, fragErr := validateResourceFragment(rawFrag)
		if fragErr != nil {
			return ResourceURI{}, fragErr
		}
		fragment = cleanFrag
	}

	var rawQuery string
	queryMap := make(map[string]string)
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		rawQuery = rest[qIdx+1:]
		rest = rest[:qIdx]
		if !spec.passthroughRaw && reEncodedTraverse.MatchString(rawQuery) {
			return ResourceURI{}, fmt.Errorf("%w: encoded traversal in query", ErrEncodedTraversal)
		}
		parsedQuery, qErr := parseResourceQuery(rawQuery, spec.passthroughRaw)
		if qErr != nil {
			return ResourceURI{}, qErr
		}
		queryMap = parsedQuery
	}

	if reEncodedTraverse.MatchString(rest) {
		return ResourceURI{}, fmt.Errorf("%w: %q", ErrEncodedTraversal, RedactURL(raw))
	}

	profile, container, targetPath, err := parseResourceTarget(scheme, spec, rest)
	if err != nil {
		return ResourceURI{}, err
	}

	var revision string
	if spec.allowRevision && targetPath != "" {
		lastSlash := strings.LastIndexByte(targetPath, '/')
		tail := targetPath[lastSlash+1:]
		if atIdx := strings.LastIndexByte(tail, '@'); atIdx >= 0 {
			candRev := tail[atIdx+1:]
			baseTail := tail[:atIdx]
			if baseTail == "" || !reResourceRevision.MatchString(candRev) {
				return ResourceURI{}, fmt.Errorf("%w: invalid revision %q", ErrInvalidURI, candRev)
			}
			revision = candRev
			targetPath = targetPath[:lastSlash+1] + baseTail
		}
	}

	return ResourceURI{
		Scheme:    scheme,
		Profile:   profile,
		Container: container,
		Path:      targetPath,
		Revision:  revision,
		Query:     queryMap,
		Fragment:  fragment,
		rawQuery:  rawQuery,
	}, nil
}

// ValidateResourceURI returns nil if raw is a valid ResourceURI v1 string.
func ValidateResourceURI(raw string) error {
	_, err := ParseResourceURI(raw)
	return err
}

func validateResourceFragment(rawFrag string) (string, error) {
	if rawFrag == "" || !strings.HasPrefix(rawFrag, "/") {
		return "", fmt.Errorf("%w: fragment must start with '/' (got %q)", ErrInvalidFragment, rawFrag)
	}
	if strings.ContainsRune(rawFrag, '\\') {
		return "", fmt.Errorf("%w: backslash in fragment %q", ErrPathTraversal, rawFrag)
	}
	if err := checkResourcePathSegments(rawFrag); err != nil {
		return "", err
	}
	cleaned := path.Clean(rawFrag)
	if !strings.HasPrefix(cleaned, "/") || cleaned == "/" {
		return "", fmt.Errorf("%w: empty fragment subpath", ErrInvalidFragment)
	}
	return cleaned, nil
}

func parseResourceQuery(rawQuery string, passthrough bool) (map[string]string, error) {
	out := make(map[string]string)
	if rawQuery == "" {
		return out, nil
	}
	if !passthrough && strings.ContainsAny(rawQuery, "<>|()") {
		return nil, fmt.Errorf("%w: expression operators forbidden in selectors %q", ErrInvalidSelector, rawQuery)
	}
	pairs := strings.Split(rawQuery, "&")
	for _, pair := range pairs {
		if pair == "" {
			return nil, fmt.Errorf("%w: empty query pair", ErrInvalidSelector)
		}
		eq := strings.IndexByte(pair, '=')
		if eq < 0 {
			if passthrough {
				out[pair] = ""
				continue
			}
			return nil, fmt.Errorf("%w: selector %q missing key=value", ErrInvalidSelector, pair)
		}
		if eq == 0 {
			return nil, fmt.Errorf("%w: empty selector key in %q", ErrInvalidSelector, pair)
		}
		key := pair[:eq]
		val := pair[eq+1:]
		if !passthrough {
			if !reSelectorKey.MatchString(key) {
				return nil, fmt.Errorf("%w: invalid selector key %q", ErrInvalidSelector, key)
			}
			if !reSelectorVal.MatchString(val) {
				return nil, fmt.Errorf("%w: invalid selector value %q for key %q", ErrInvalidSelector, val, key)
			}
		}
		out[key] = val
	}
	return out, nil
}

func parseResourceTarget(scheme string, spec resourceSchemeSpec, rest string) (profile, container, targetPath string, err error) {
	if strings.ContainsRune(rest, '\\') {
		return "", "", "", fmt.Errorf("%w: backslash in path", ErrPathTraversal)
	}

	firstSeg, afterFirst := splitFirstResourceSegment(rest)

	if strings.ContainsRune(firstSeg, '@') {
		if strings.HasPrefix(firstSeg, "@") {
			if !spec.allowProfile {
				return "", "", "", fmt.Errorf("%w: scheme %q forbids @profile", ErrProfileNotAllowed, scheme)
			}
			candProfile := firstSeg[1:]
			if !reResourceProfile.MatchString(candProfile) {
				return "", "", "", fmt.Errorf("%w: malformed profile %q", ErrInvalidProfile, candProfile)
			}
			profile = candProfile
			rest = afterFirst
		} else {
			atIdx := strings.IndexByte(firstSeg, '@')
			userPart := firstSeg[:atIdx]
			hostPart := firstSeg[atIdx+1:]
			if strings.ContainsRune(userPart, ':') {
				return "", "", "", fmt.Errorf("%w: credentials in URI authority", ErrEmbeddedCredentials)
			}
			if scheme == schemeGDrive && reResourceProfile.MatchString(userPart) && hostPart != "" && !strings.ContainsRune(hostPart, '@') {
				profile = userPart
				if afterFirst != "" {
					rest = hostPart + "/" + afterFirst
				} else {
					rest = hostPart
				}
			} else {
				return "", "", "", fmt.Errorf("%w: authority userinfo is not allowed", ErrEmbeddedCredentials)
			}
		}
	}

	switch spec.cMode {
	case containerNone:
		cleaned, cleanErr := cleanResourceRelativePath(rest)
		if cleanErr != nil {
			return "", "", "", cleanErr
		}
		return profile, "", cleaned, nil

	case containerRequired:
		cName, sub := splitFirstResourceSegment(rest)
		if cName == "" {
			return "", "", "", fmt.Errorf("%w: scheme %q requires bucket/share container", ErrMissingContainer, scheme)
		}
		if strings.ContainsRune(cName, '@') {
			return "", "", "", fmt.Errorf("%w: userinfo forbidden in container", ErrEmbeddedCredentials)
		}
		if strings.ContainsRune(cName, ':') {
			return "", "", "", fmt.Errorf("%w: invalid container %q", ErrInvalidContainer, cName)
		}
		cleaned, cleanErr := cleanResourceRelativePath(sub)
		if cleanErr != nil {
			return "", "", "", cleanErr
		}
		return profile, cName, cleaned, nil

	case containerHostPort:
		hostPort, sub := splitFirstResourceSegment(rest)
		if hostPort == "" {
			return "", "", "", fmt.Errorf("%w: scheme %q requires host[:port]", ErrMissingContainer, scheme)
		}
		cleaned, cleanErr := cleanResourceRelativePath(sub)
		if cleanErr != nil {
			return "", "", "", cleanErr
		}
		return "", hostPort, cleaned, nil

	case containerEmptyOrLocalhost:
		if strings.HasPrefix(rest, "/") {
			if err := checkResourcePathSegments(rest); err != nil {
				return "", "", "", err
			}
			return "", "", path.Clean(rest), nil
		}
		host, sub := splitFirstResourceSegment(rest)
		if strings.EqualFold(host, "localhost") {
			absPath := "/" + sub
			if err := checkResourcePathSegments(absPath); err != nil {
				return "", "", "", err
			}
			return "", "", path.Clean(absPath), nil
		}
		return "", "", "", fmt.Errorf("%w: file URI host %q is unsupported (only empty or localhost allowed)", ErrInvalidContainer, host)

	default:
		return "", "", "", fmt.Errorf("%w: unknown container mode", ErrInvalidURI)
	}
}

func splitFirstResourceSegment(s string) (first, rest string) {
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		return s[:idx], s[idx+1:]
	}
	return s, ""
}

func checkResourcePathSegments(p string) error {
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: dot segment %q in path %q", ErrPathTraversal, seg, p)
		}
	}
	return nil
}

func cleanResourceRelativePath(p string) (string, error) {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return "", nil
	}
	if err := checkResourcePathSegments(trimmed); err != nil {
		return "", err
	}
	return path.Clean(trimmed), nil
}

// Canonical formats the ResourceURI deterministically (idempotent).
func (u ResourceURI) Canonical() string {
	return u.format(false)
}

// Redact formats the ResourceURI while scrubbing sensitive query parameters.
func (u ResourceURI) Redact() string {
	return u.format(true)
}

// Parent returns the parent directory URI and final path basename.
func (u ResourceURI) Parent() (parentURI, baseName string, err error) {
	if u.Path == "" || u.Path == "/" {
		return "", "", fmt.Errorf("%w: URI %q has no path segment", ErrInvalidURI, u.Redact())
	}
	baseName = path.Base(u.Path)
	dir := path.Dir(u.Path)
	if dir == "." {
		dir = ""
	}
	parent := ResourceURI{
		Scheme:    u.Scheme,
		Profile:   u.Profile,
		Container: u.Container,
		Path:      dir,
	}
	return parent.format(false), baseName, nil
}

func (u ResourceURI) format(redactSecrets bool) string {
	var b strings.Builder
	b.WriteString(u.Scheme)
	b.WriteString("://")

	if u.Scheme == schemeFile {
		b.WriteString(u.Path)
	} else {
		needSlash := false
		if u.Profile != "" {
			b.WriteByte('@')
			b.WriteString(u.Profile)
			needSlash = true
		}
		if u.Container != "" {
			if needSlash {
				b.WriteByte('/')
			}
			b.WriteString(u.Container)
			needSlash = true
		}
		if u.Path != "" {
			if needSlash {
				b.WriteByte('/')
			}
			b.WriteString(u.Path)
		}
	}

	if u.Revision != "" {
		b.WriteByte('@')
		b.WriteString(u.Revision)
	}

	spec := resourceSchemeRegistry[u.Scheme]
	if spec.passthroughRaw && u.rawQuery != "" {
		b.WriteByte('?')
		if redactSecrets {
			b.WriteString(redactResourceRawQuery(u.rawQuery))
		} else {
			b.WriteString(u.rawQuery)
		}
	} else if len(u.Query) > 0 {
		keys := make([]string, 0, len(u.Query))
		for k := range u.Query {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('?')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte('&')
			}
			b.WriteString(k)
			b.WriteByte('=')
			if redactSecrets && isSensitiveResourceQueryKey(k) {
				b.WriteString("REDACTED")
			} else {
				b.WriteString(u.Query[k])
			}
		}
	}

	if u.Fragment != "" {
		b.WriteByte('#')
		b.WriteString(u.Fragment)
	}
	return b.String()
}

func isSensitiveResourceQueryKey(key string) bool {
	_, ok := sensitiveQueryKeys[strings.ToLower(key)]
	return ok
}

func redactResourceRawQuery(raw string) string {
	pairs := strings.Split(raw, "&")
	for i, pair := range pairs {
		eq := strings.IndexByte(pair, '=')
		if eq > 0 && isSensitiveResourceQueryKey(pair[:eq]) {
			pairs[i] = pair[:eq+1] + "REDACTED"
		}
	}
	return strings.Join(pairs, "&")
}
