// Package updater provides zero-dependency, Ed25519-signed self-update verification,
// anti-rollback manifest validation, atomic binary replacement, and scheduled auto-updates.
package updater

import (
	"strconv"
	"strings"
)

// AutoUpdateConfig controls background signed self-updates.
type AutoUpdateConfig struct {
	Mode               string `json:"mode,omitempty"`                 // "apply" (default) | "notify" | "off"
	Track              string `json:"track,omitempty"`                // "stable" (default) | "canary"
	ManifestURL        string `json:"manifest_url,omitempty"`         // optional HTTPS override
	CheckIntervalHours int    `json:"check_interval_hours,omitempty"` // default 6 (1..168)
	MaintenanceWindow  string `json:"maintenance_window,omitempty"`   // optional local "HH:MM-HH:MM"
	AllowPrerelease    bool   `json:"allow_prerelease,omitempty"`     // stable defaults false; canary always allows
}

// IsDevVersion reports whether ver represents a local development or unversioned build.
func IsDevVersion(ver string) bool {
	s := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ver), "v")))
	if s == "" || s == "dev" {
		return true
	}
	if _, pre, ok := strings.Cut(s, "-"); ok {
		pre = strings.SplitN(pre, "+", 2)[0]
		if pre == "dev" || strings.HasPrefix(pre, "dev.") || strings.HasPrefix(pre, "dev-") {
			return true
		}
	}
	return false
}

// CompareSemVer compares SemVer 2.0.0 versions (ignoring leading "v" and "+build" metadata),
// including prerelease precedence. Returns -1 if a < b, 0 if equal/unparseable, +1 if a > b.
func CompareSemVer(a, b string) int {
	pa, preA, okA := parseSemVer(a)
	pb, preB, okB := parseSemVer(b)
	if !okA || !okB {
		return 0
	}
	for i := range 3 {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return comparePrerelease(preA, preB)
}

// HasPrerelease reports whether raw is a valid SemVer string containing a prerelease identifier.
func HasPrerelease(raw string) bool {
	_, pre, ok := parseSemVer(raw)
	return ok && pre != ""
}

func parseSemVer(raw string) (core [3]int, prerelease string, ok bool) {
	s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "v"))
	if s == "" || strings.EqualFold(s, "dev") {
		return core, "", false
	}
	if cut, _, hasBuild := strings.Cut(s, "+"); hasBuild {
		s = cut
	}
	if cut, pre, hasPre := strings.Cut(s, "-"); hasPre {
		s = cut
		prerelease = strings.TrimSpace(pre)
		if prerelease == "" {
			return core, "", false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return core, "", false
	}
	for i := range parts {
		if parts[i] == "" {
			return core, "", false
		}
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return core, "", false
		}
		core[i] = n
	}
	return core, prerelease, true
}

func comparePrerelease(a, b string) int {
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return 1
	case b == "":
		return -1
	}
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		ai, bi := ap[i], bp[i]
		if ai == bi {
			continue
		}
		an, aNum := strconv.Atoi(ai)
		bn, bNum := strconv.Atoi(bi)
		switch {
		case aNum == nil && bNum == nil:
			if an < bn {
				return -1
			}
			return 1
		case aNum == nil && bNum != nil:
			return -1
		case aNum != nil && bNum == nil:
			return 1
		default:
			if ai < bi {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(ap) < len(bp):
		return -1
	case len(ap) > len(bp):
		return 1
	default:
		return 0
	}
}
