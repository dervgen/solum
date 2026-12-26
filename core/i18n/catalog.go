package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

//go:embed locales/*/messages.json
var localeFS embed.FS

// DefaultCatalog is the package-level catalog loaded from embedded locale files.
// It is initialized at package init time and is safe for concurrent reads.
var DefaultCatalog *Catalog

func init() {
	var err error
	DefaultCatalog, err = NewCatalog(localeFS, "locales")
	if err != nil {
		panic(fmt.Sprintf("i18n: failed to load default catalog: %v", err))
	}
}

// Catalog holds locale → code → message mappings. It is safe for concurrent
// reads after construction (read-only). Thread safety is guaranteed by the
// fact that the internal map is never modified after [NewCatalog] returns.
type Catalog struct {
	// messages maps locale → (code → message).
	messages map[string]map[string]string
}

// NewCatalog creates a new Catalog by loading JSON message files from the given
// embedded filesystem. It scans dir/<locale>/messages.json for all locales.
func NewCatalog(fs embed.FS, dir string) (*Catalog, error) {
	entries, err := fs.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("i18n: read dir %q: %w", dir, err)
	}

	messages := make(map[string]map[string]string, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		locale := entry.Name()
		filePath := path.Join(dir, locale, "messages.json")

		data, err := fs.ReadFile(filePath)
		if err != nil {
			return nil, fmt.Errorf("i18n: read %q: %w", filePath, err)
		}

		var msgs map[string]string
		if err := json.Unmarshal(data, &msgs); err != nil {
			return nil, fmt.Errorf("i18n: parse %q: %w", filePath, err)
		}
		messages[locale] = msgs
	}

	return &Catalog{messages: messages}, nil
}

// Lookup retrieves the localized message for the given error code and locale.
// It implements a fallback chain: exact locale → language prefix → "en".
//
// For example, Lookup("SOLUM_NOT_FOUND", "zh-CN") tries:
//  1. zh-CN/messages.json
//  2. zh/messages.json
//  3. en/messages.json
//
// Returns the message and true if found, or ("", false) if no message exists
// for the code in any fallback locale.
func (c *Catalog) Lookup(code, locale string) (string, bool) {
	// Try exact locale.
	if msgs, ok := c.messages[locale]; ok {
		if msg, ok := msgs[code]; ok {
			return msg, true
		}
	}

	// Try language prefix (e.g., "zh-CN" → "zh").
	if idx := strings.IndexAny(locale, "-_"); idx > 0 {
		lang := locale[:idx]
		if msgs, ok := c.messages[lang]; ok {
			if msg, ok := msgs[code]; ok {
				return msg, true
			}
		}
	}

	// Fall back to English.
	if locale != DefaultLocale {
		if msgs, ok := c.messages[DefaultLocale]; ok {
			if msg, ok := msgs[code]; ok {
				return msg, true
			}
		}
	}

	return "", false
}
