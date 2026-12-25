// Package nodelabels provides Kubernetes-style node label validation,
// hardware label synthesis, legacy flat-label migration, and label selectors.
//
// Labels are strictly scheduling/profiling metadata and MUST NEVER be used for
// security authorization or privilege escalation (control-plane ACL tags use
// the separate "tag:<slug>" namespace and are explicitly rejected here).
package nodelabels

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxLabels caps the number of user-defined labels on a single node.
	MaxLabels = 32
	// MaxPrefixLen caps the optional DNS subdomain prefix before "/".
	MaxPrefixLen = 253
	// MaxNameLen caps the label name segment.
	MaxNameLen = 63
	// MaxValueLen caps the label value length.
	MaxValueLen = 63
	// MaxSelectorTerms caps comma-separated requirements in one selector expression.
	MaxSelectorTerms = 16
	// DefaultDomain is the default DNS domain namespace for Schema keys.
	DefaultDomain = "solum.dervgen.dev"
	labelTrue     = "true"
)

// Schema defines the well-known read-only system/hardware, role, topology, and
// legacy label prefixes for a specific domain namespace (e.g. "solum.dervgen.dev").
type Schema struct {
	Domain            string
	KeyOS             string
	KeyArch           string
	KeySandbox        string
	KeyCPUCores       string
	KeyMemoryGB       string
	KeyGPU            string
	KeyGPUVendor      string
	KeyGPUModel       string
	RolePrefix        string
	KeyTopologyEnv    string
	KeyTopologyRegion string
	LegacyPrefix      string
	systemKeys        map[string]bool
}

// NewSchema constructs a Schema scoped to domain. If domain is empty, DefaultDomain is used.
func NewSchema(domain string) *Schema {
	d := strings.TrimSpace(strings.TrimSuffix(domain, "/"))
	if d == "" {
		d = DefaultDomain
	}
	s := &Schema{
		Domain:            d,
		KeyOS:             d + "/os",
		KeyArch:           d + "/arch",
		KeySandbox:        d + "/sandbox",
		KeyCPUCores:       d + "/cpu-cores",
		KeyMemoryGB:       d + "/memory-gb",
		KeyGPU:            d + "/gpu",
		KeyGPUVendor:      d + "/gpu-vendor",
		KeyGPUModel:       d + "/gpu-model",
		RolePrefix:        "node-role." + d + "/",
		KeyTopologyEnv:    "topology." + d + "/env",
		KeyTopologyRegion: "topology." + d + "/region",
		LegacyPrefix:      "legacy." + d + "/",
	}
	s.systemKeys = map[string]bool{
		s.KeyOS:        true,
		s.KeyArch:      true,
		s.KeySandbox:   true,
		s.KeyCPUCores:  true,
		s.KeyMemoryGB:  true,
		s.KeyGPU:       true,
		s.KeyGPUVendor: true,
		s.KeyGPUModel:  true,
	}
	return s
}

// DefaultSchema is the package-level Schema using DefaultDomain.
var DefaultSchema = NewSchema(DefaultDomain)

var standardRoles = map[string]bool{
	"light-dev": true,
	"dev":       true,
	"compute":   true,
	"gpu":       true,
	"build":     true,
	"review":    true,
	"pr":        true,
}

var standardTopologyEnvs = map[string]bool{
	"home":   true,
	"office": true,
	"cloud":  true,
	"colab":  true,
	"hosted": true,
}

// StandardRoles returns the sorted list of well-known node role names.
func StandardRoles() []string {
	return []string{"build", "compute", "dev", "gpu", "light-dev", "pr", "review"}
}

// IsStandardRole reports whether role is one of the well-known role slugs.
func IsStandardRole(role string) bool {
	return standardRoles[strings.ToLower(strings.TrimSpace(role))]
}

// IsSystemKey reports whether key is a read-only system/hardware probe label in s.
func (s *Schema) IsSystemKey(key string) bool {
	return s.systemKeys[key]
}

// ValidateKey validates a Kubernetes-style label key:
// optional DNS subdomain prefix (<=253) + "/" + name (1..63, [a-z0-9]([-a-z0-9_.]*[a-z0-9])?).
// Empty keys and security "tag:*" prefixes are always rejected.
func ValidateKey(key string) error {
	if key == "" {
		return errors.New("nodelabels: key must not be empty")
	}
	if strings.HasPrefix(strings.ToLower(key), "tag:") {
		return fmt.Errorf("nodelabels: security tag prefix is forbidden in labels: %q", key)
	}
	parts := strings.Split(key, "/")
	if len(parts) > 2 {
		return fmt.Errorf("nodelabels: key must contain at most one '/': %q", key)
	}
	name := parts[0]
	if len(parts) == 2 {
		prefix := parts[0]
		name = parts[1]
		if err := validateDNSSubdomain(prefix); err != nil {
			return fmt.Errorf("nodelabels: invalid key prefix %q: %w", prefix, err)
		}
	}
	if err := validateNameOrValue(name, MaxNameLen, false); err != nil {
		return fmt.Errorf("nodelabels: invalid key name %q: %w", name, err)
	}
	return nil
}

// ValidateValue validates a Kubernetes-style label value.
func ValidateValue(val string) error {
	if err := validateNameOrValue(val, MaxValueLen, true); err != nil {
		return fmt.Errorf("nodelabels: invalid value %q: %w", val, err)
	}
	return nil
}

// SanitizeUserLabels validates and copies user-supplied labels under schema s.
func (s *Schema) SanitizeUserLabels(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxLabels {
		return nil, fmt.Errorf("nodelabels: too many labels (%d > max %d)", len(in), MaxLabels)
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make(map[string]string, len(in))
	for _, k := range keys {
		if err := ValidateKey(k); err != nil {
			return nil, err
		}
		if s.IsSystemKey(k) {
			return nil, fmt.Errorf("nodelabels: cannot set read-only system probe key %q", k)
		}
		v := in[k]
		if err := ValidateValue(v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// BuildHardwareLabels synthesizes read-only system/hardware probe labels under schema s.
func (s *Schema) BuildHardwareLabels(osName, arch, sandbox string, cpuCores, memGB int, gpu bool, gpuVendor, gpuModel string) map[string]string {
	out := make(map[string]string, 8)
	if v := NormalizeSlug(osName); v != "" {
		out[s.KeyOS] = v
	}
	if v := NormalizeSlug(arch); v != "" {
		out[s.KeyArch] = v
	}
	if v := NormalizeSlug(sandbox); v != "" {
		out[s.KeySandbox] = v
	}
	if cpuCores > 0 {
		out[s.KeyCPUCores] = strconv.Itoa(cpuCores)
	}
	if memGB > 0 {
		out[s.KeyMemoryGB] = strconv.Itoa(memGB)
	}
	if gpu {
		out[s.KeyGPU] = labelTrue
		if v := NormalizeSlug(gpuVendor); v != "" {
			out[s.KeyGPUVendor] = v
		}
		if v := NormalizeSlug(gpuModel); v != "" {
			out[s.KeyGPUModel] = v
		}
	} else {
		out[s.KeyGPU] = "false"
	}
	return out
}

// MergeEffectiveLabels merges legacy flat []string labels, user-configured K8s labels,
// and system probe labels with strict precedence: sys > user > legacy.
func (s *Schema) MergeEffectiveLabels(legacy []string, user, sys map[string]string) map[string]string {
	out := make(map[string]string, len(legacy)+len(user)+len(sys))

	for _, raw := range legacy {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		lower := strings.ToLower(item)
		if strings.HasPrefix(lower, "tag:") {
			continue
		}
		if standardRoles[lower] {
			out[s.RolePrefix+lower] = labelTrue
			continue
		}
		if standardTopologyEnvs[lower] {
			out[s.KeyTopologyEnv] = lower
			continue
		}
		if k, v, ok := strings.Cut(lower, "="); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if ValidateKey(k) == nil && ValidateValue(v) == nil && !s.IsSystemKey(k) {
				out[k] = v
			}
			continue
		}
		if ValidateValue(lower) == nil && lower != "" {
			out[s.LegacyPrefix+lower] = labelTrue
		}
	}

	for k, v := range user {
		if ValidateKey(k) != nil || ValidateValue(v) != nil || s.IsSystemKey(k) {
			continue
		}
		out[k] = v
	}

	for k, v := range sys {
		if ValidateKey(k) != nil || ValidateValue(v) != nil {
			continue
		}
		out[k] = v
	}

	if len(out) == 0 {
		return nil
	}
	return out
}

// NormalizeSlug converts arbitrary hardware/OS strings into a valid lowercase label value slug.
func NormalizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	prevDash := false
	for i := range len(s) {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevDash = false
		} else if c == '_' || c == '.' || c == '-' {
			if b.Len() > 0 && !prevDash {
				b.WriteByte(c)
				prevDash = c == '-'
			}
		} else {
			if b.Len() > 0 && !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
		}
	}
	res := strings.TrimRight(b.String(), "-_.")
	if len(res) > MaxValueLen {
		res = strings.TrimRight(res[:MaxValueLen], "-_.")
	}
	if res == "" || ValidateValue(res) != nil {
		return ""
	}
	return res
}

type selectorOp int

const (
	opExists selectorOp = iota
	opNotExists
	opEquals
	opNotEquals
)

type requirement struct {
	key string
	op  selectorOp
	val string
}

// Selector is a compiled Kubernetes-style label selector.
type Selector struct {
	reqs []requirement
}

// Empty reports whether the selector has no requirements.
func (s Selector) Empty() bool {
	return len(s.reqs) == 0
}

// ParseSelector compiles a comma-separated label selector expression.
func ParseSelector(expr string) (Selector, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" {
		return Selector{}, nil
	}
	parts := strings.Split(trimmed, ",")
	if len(parts) > MaxSelectorTerms {
		return Selector{}, fmt.Errorf("nodelabels: selector has too many terms (%d > max %d)", len(parts), MaxSelectorTerms)
	}
	reqs := make([]requirement, 0, len(parts))
	for _, raw := range parts {
		term := strings.TrimSpace(raw)
		if term == "" {
			return Selector{}, fmt.Errorf("nodelabels: empty selector term in %q", expr)
		}
		if k, v, ok := strings.Cut(term, "!="); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if err := ValidateKey(k); err != nil {
				return Selector{}, err
			}
			if err := ValidateValue(v); err != nil {
				return Selector{}, err
			}
			reqs = append(reqs, requirement{key: k, op: opNotEquals, val: v})
			continue
		}
		if k, v, ok := strings.Cut(term, "="); ok {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if err := ValidateKey(k); err != nil {
				return Selector{}, err
			}
			if err := ValidateValue(v); err != nil {
				return Selector{}, err
			}
			reqs = append(reqs, requirement{key: k, op: opEquals, val: v})
			continue
		}
		if strings.HasPrefix(term, "!") {
			k := strings.TrimSpace(term[1:])
			if err := ValidateKey(k); err != nil {
				return Selector{}, err
			}
			reqs = append(reqs, requirement{key: k, op: opNotExists})
			continue
		}
		if err := ValidateKey(term); err != nil {
			return Selector{}, err
		}
		reqs = append(reqs, requirement{key: term, op: opExists})
	}
	return Selector{reqs: reqs}, nil
}

// Match reports whether labels satisfies every requirement in the selector.
func (s Selector) Match(labels map[string]string) bool {
	for _, r := range s.reqs {
		v, exists := labels[r.key]
		switch r.op {
		case opExists:
			if !exists {
				return false
			}
		case opNotExists:
			if exists {
				return false
			}
		case opEquals:
			if !exists || v != r.val {
				return false
			}
		case opNotEquals:
			if exists && v == r.val {
				return false
			}
		}
	}
	return true
}

func validateDNSSubdomain(prefix string) error {
	if prefix == "" || len(prefix) > MaxPrefixLen {
		return fmt.Errorf("length must be 1..%d", MaxPrefixLen)
	}
	segments := strings.Split(prefix, ".")
	for _, seg := range segments {
		if seg == "" || len(seg) > MaxNameLen {
			return fmt.Errorf("DNS label %q length must be 1..%d", seg, MaxNameLen)
		}
		if !isLowerAlnum(seg[0]) || !isLowerAlnum(seg[len(seg)-1]) {
			return fmt.Errorf("DNS label %q must start and end with [a-z0-9]", seg)
		}
		for i := 1; i < len(seg)-1; i++ {
			c := seg[i]
			if !isLowerAlnum(c) && c != '-' {
				return fmt.Errorf("DNS label %q contains invalid char %q", seg, c)
			}
		}
	}
	return nil
}

func validateNameOrValue(s string, maxLen int, allowEmpty bool) error {
	if s == "" {
		if allowEmpty {
			return nil
		}
		return errors.New("must not be empty")
	}
	if len(s) > maxLen {
		return fmt.Errorf("length %d exceeds max %d", len(s), maxLen)
	}
	if !isLowerAlnum(s[0]) || !isLowerAlnum(s[len(s)-1]) {
		return errors.New("must start and end with [a-z0-9]")
	}
	for i := 1; i < len(s)-1; i++ {
		c := s[i]
		if !isLowerAlnum(c) && c != '-' && c != '_' && c != '.' {
			return fmt.Errorf("contains invalid char %q", c)
		}
	}
	return nil
}

func isLowerAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}
