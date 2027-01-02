// Package browser validates and launches external URLs in the OS default browser.
package browser

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os/exec"
	"runtime"
	"strings"

	"github.com/dervgen/solum/core/deviceauth"
)

// ValidateBrowserURL verifies that rawURL is a safe HTTPS origin (or loopback HTTP)
// without userinfo, fragments, whitespace, quotes, or control characters before
// handing it to an OS browser.
// Query strings (including RFC 3986 percent-encoded OAuth/OIDC parameters) are preserved.
func ValidateBrowserURL(rawURL string) (string, error) {
	for i := range len(rawURL) {
		ch := rawURL[i]
		if ch < 0x20 || ch == 0x7f {
			return "", errors.New("pal/browser: browser URL must not contain control characters")
		}
	}
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("pal/browser: browser URL is required")
	}
	if strings.ContainsAny(trimmed, " \t\"'`") {
		return "", errors.New("pal/browser: browser URL must not contain whitespace or quote characters")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("pal/browser: invalid browser URL %q", rawURL)
	}
	if u.User != nil || u.Fragment != "" {
		return "", errors.New("pal/browser: browser URL must not include userinfo or fragment")
	}
	origin := u.Scheme + "://" + u.Host
	if _, err := deviceauth.ValidateServerURL(origin); err != nil {
		return "", fmt.Errorf("pal/browser: unsafe browser URL: %w", err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return u.String(), nil
}

// OpenBrowser launches the OS default browser for a validated HTTPS (or loopback HTTP)
// URL without invoking a shell.
func OpenBrowser(rawURL string) error {
	safeURL, err := ValidateBrowserURL(rawURL)
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", safeURL) //nolint:gosec // G204: safeURL validated as HTTPS or loopback HTTP with no control chars
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", safeURL) //nolint:gosec // G204: safeURL validated above without shell invocation
	default:
		cmd = exec.Command("xdg-open", safeURL) //nolint:gosec // G204: safeURL validated above without shell invocation
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("pal/browser: open browser: %w", err)
	}
	// Reap the launcher process asynchronously so Unix systems do not accumulate
	// <defunct> zombie processes (os.Process.Release does not call waitpid).
	go func() {
		if wErr := cmd.Wait(); wErr != nil {
			slog.Debug("pal/browser: helper process exited with error", "error", wErr)
		}
	}()
	return nil
}
