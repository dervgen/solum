// Package lasset provides zero-dependency lightweight external asset distribution
// primitives (assets_manifest.json parsing/validation, tier filtering, cascading
// multi-mirror resolution, SHA-256 verified archive fetching/extraction with
// protected build-file & path-traversal guards, and deterministic tar.gz packing).
package lasset

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/netguard"
)

const (
	// DefaultManifestRelPath is the canonical manifest path relative to a repository root.
	DefaultManifestRelPath = "assets/assets_manifest.json"
	// TierLAsset is the default lightweight development asset tier.
	TierLAsset = "lasset"
	// DefaultMaxArchiveBytes caps downloaded archive size (2 GiB) to prevent unbounded memory/disk exhaustion.
	DefaultMaxArchiveBytes int64 = 2 << 30
	// DefaultMaxExtractedFileBytes caps any single extracted file (512 MiB) against zip/gzip bombs.
	DefaultMaxExtractedFileBytes int64 = 512 << 20
)

var (
	// ErrInvalidManifest indicates schema or integrity validation errors in assets_manifest.json.
	ErrInvalidManifest = errors.New("lasset: invalid manifest")
	// ErrPackageNotFound indicates the requested package ID is absent from the manifest.
	ErrPackageNotFound = errors.New("lasset: package not found")
	// ErrChecksumMismatch indicates a downloaded archive failed SHA-256 verification.
	ErrChecksumMismatch = errors.New("lasset: sha256 checksum mismatch")
	// ErrProtectedFile indicates an archive attempted to overwrite a protected build/VCS file.
	ErrProtectedFile = errors.New("lasset: protected build file overwrite forbidden")
	// ErrUnsafeArchivePath indicates an archive contained path traversal, absolute path, or symlink escape.
	ErrUnsafeArchivePath = errors.New("lasset: unsafe archive entry path")
	// ErrNoMirrorSucceeded indicates all configured mirrors failed for a package download.
	ErrNoMirrorSucceeded = errors.New("lasset: all mirrors failed")
)

var (
	envPlaceholderRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	sha256HexRE      = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

	validTiers = map[string]struct{}{
		TierLAsset:    {},
		"aaa":         {},
		"cinema":      {},
		"cinema_eval": {},
	}
	validLicenseScopes = map[string]struct{}{
		"permissive":          {},
		"eval_non_commercial": {},
	}
	// ProtectedFilenames are repository control/build files that archive extraction must never overwrite.
	ProtectedFilenames = map[string]struct{}{
		"BUILD":           {},
		"BUILD.bazel":     {},
		"MODULE.bazel":    {},
		"WORKSPACE":       {},
		"WORKSPACE.bazel": {},
		".gitkeep":        {},
		".gitignore":      {},
	}
)

// TierSpec describes a named asset tier in assets_manifest.json.
type TierSpec struct {
	Description string `json:"description,omitempty"`
}

// Package describes one downloadable L-Asset archive entry in assets_manifest.json.
type Package struct {
	Version      string  `json:"version"`
	Tier         string  `json:"tier,omitempty"`
	LicenseScope string  `json:"license_scope,omitempty"`
	Format       string  `json:"format,omitempty"`
	Archive      string  `json:"archive"`
	SHA256       string  `json:"sha256"`
	Status       string  `json:"status,omitempty"`
	InstallDir   string  `json:"install_dir"`
	License      string  `json:"license,omitempty"`
	Description  string  `json:"description,omitempty"`
	VitalFile    string  `json:"vital_file,omitempty"`
	Fallback     string  `json:"fallback,omitempty"`
	SizeMB       float64 `json:"size_mb,omitempty"`
	SizeBytes    int64   `json:"size_bytes,omitempty"`
	FileCount    int     `json:"file_count,omitempty"`
}

// Manifest is the top-level schema of assets/assets_manifest.json.
type Manifest struct {
	Tiers    map[string]TierSpec `json:"tiers,omitempty"`
	Packages map[string]Package  `json:"packages"`
	Schema   string              `json:"$schema,omitempty"`
	Version  string              `json:"version"`
	Mirrors  []string            `json:"mirrors"`
}

// FetchOptions configures Fetch behavior.
type FetchOptions struct {
	HTTPClient        *http.Client
	EnvLookup         func(string) string
	RepoRoot          string
	PackageName       string
	MirrorOverride    string
	MaxArchiveBytes   int64
	MaxExtractedBytes int64
	Force             bool
}

// FetchResult reports the outcome of fetching a single package.
type FetchResult struct {
	PackageName string
	InstallDir  string
	MirrorUsed  string
	SHA256      string
	BytesRead   int64
	FilesCount  int
	Skipped     bool
}

// PackOptions configures deterministic archive packing.
type PackOptions struct {
	RepoRoot       string
	ManifestPath   string
	PackageName    string
	OutputDir      string
	SourceEpochSec int64
	UpdateManifest bool
}

// PackResult reports deterministic packing metrics.
type PackResult struct {
	PackageName string
	ArchivePath string
	SHA256      string
	SizeBytes   int64
	SizeMB      float64
	FileCount   int
}

// TierAllowlist returns the set of allowed package tiers for a requested tier selector.
// The opt-in "cinema_eval" tier is included only when includeEval is true.
func TierAllowlist(tier string, includeEval bool) map[string]bool {
	allowed := map[string]bool{TierLAsset: true}
	switch strings.TrimSpace(strings.ToLower(tier)) {
	case "", TierLAsset:
		// default lasset only
	case "aaa":
		allowed["aaa"] = true
	case "cinema", "all":
		allowed["aaa"] = true
		allowed["cinema"] = true
	}
	if includeEval {
		allowed["cinema_eval"] = true
	}
	return allowed
}

// EffectiveTier normalizes an empty package tier to "lasset".
func EffectiveTier(pkg Package) string {
	t := strings.TrimSpace(pkg.Tier)
	if t == "" {
		return TierLAsset
	}
	return t
}

// LoadManifest reads and validates an assets_manifest.json file.
func LoadManifest(manifestPath string) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Clean(manifestPath)) //nolint:gosec // G304: caller-specified manifest path
	if err != nil {
		return nil, fmt.Errorf("lasset: read manifest %s: %w", manifestPath, err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("%w: decode %s: %w", ErrInvalidManifest, manifestPath, err)
	}
	if errs := ValidateManifest(&m); len(errs) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrInvalidManifest, strings.Join(errs, "; "))
	}
	return &m, nil
}

// ValidateManifest checks schema completeness, tier/license invariants, and integrity fields.
func ValidateManifest(m *Manifest) []string {
	if m == nil {
		return []string{"nil manifest"}
	}
	var errs []string
	if strings.TrimSpace(m.Version) == "" {
		errs = append(errs, "missing 'version' field")
	}
	if len(m.Mirrors) == 0 {
		errs = append(errs, "empty or missing 'mirrors' array")
	}
	if len(m.Packages) == 0 {
		errs = append(errs, "empty or missing 'packages' object")
		return errs
	}

	names := make([]string, 0, len(m.Packages))
	for k := range m.Packages {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		pkg := m.Packages[name]
		if strings.TrimSpace(pkg.Version) == "" {
			errs = append(errs, fmt.Sprintf("package %s: missing 'version'", name))
		}
		tier := EffectiveTier(pkg)
		if _, ok := validTiers[tier]; !ok {
			errs = append(errs, fmt.Sprintf("package %s: invalid tier %q", name, tier))
		}
		scope := strings.TrimSpace(pkg.LicenseScope)
		if scope == "" {
			scope = "permissive"
		}
		if _, ok := validLicenseScopes[scope]; !ok {
			errs = append(errs, fmt.Sprintf("package %s: invalid license_scope %q", name, scope))
		}
		if tier == "cinema_eval" && scope != "eval_non_commercial" {
			errs = append(errs, fmt.Sprintf("package %s: tier 'cinema_eval' requires license_scope='eval_non_commercial'", name))
		}
		if strings.TrimSpace(pkg.InstallDir) == "" {
			errs = append(errs, fmt.Sprintf("package %s: missing 'install_dir'", name))
		} else if _, err := cleanSafeRelPath(pkg.InstallDir); err != nil {
			errs = append(errs, fmt.Sprintf("package %s: unsafe install_dir %q: %v", name, pkg.InstallDir, err))
		}

		status := strings.TrimSpace(pkg.Status)
		if status == "" {
			status = "ready"
		}
		if status == "pending" {
			if strings.TrimSpace(pkg.Fallback) == "" {
				errs = append(errs, fmt.Sprintf("package %s: pending status requires explicit 'fallback'", name))
			}
			continue
		}
		if strings.TrimSpace(pkg.Archive) == "" {
			errs = append(errs, fmt.Sprintf("package %s: missing 'archive'", name))
		}
		if !sha256HexRE.MatchString(strings.TrimSpace(pkg.SHA256)) {
			errs = append(errs, fmt.Sprintf("package %s: invalid sha256 %q (expected 64 hex chars)", name, pkg.SHA256))
		}
	}
	return errs
}

// ResolveMirrors expands ${ENV_VAR} mirror templates, prepends an optional override,
// filters empty/unexpanded entries, and deduplicates while preserving priority order.
func ResolveMirrors(mirrors []string, envLookup func(string) string, override string) []string {
	if envLookup == nil {
		envLookup = os.Getenv
	}
	seen := make(map[string]struct{}, len(mirrors)+1)
	out := make([]string, 0, len(mirrors)+1)
	add := func(raw string) {
		expanded := envPlaceholderRE.ReplaceAllStringFunc(raw, func(match string) string {
			sub := envPlaceholderRE.FindStringSubmatch(match)
			if len(sub) != 2 {
				return ""
			}
			return strings.TrimSpace(envLookup(sub[1]))
		})
		trimmed := strings.TrimRight(strings.TrimSpace(expanded), "/")
		if trimmed == "" || strings.Contains(trimmed, "${") {
			return
		}
		if !strings.HasPrefix(trimmed, "http://") && !strings.HasPrefix(trimmed, "https://") {
			return
		}
		if _, dup := seen[trimmed]; dup {
			return
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if strings.TrimSpace(override) != "" {
		add(override)
	}
	for _, m := range mirrors {
		add(m)
	}
	return out
}

// SelectPackages filters manifest package IDs by tier allowlist and returns sorted names.
func SelectPackages(m *Manifest, tier string, includeEval bool) []string {
	if m == nil {
		return nil
	}
	allowed := TierAllowlist(tier, includeEval)
	out := make([]string, 0, len(m.Packages))
	for name := range m.Packages {
		pkg := m.Packages[name]
		if strings.EqualFold(strings.TrimSpace(pkg.Status), "pending") {
			continue
		}
		if allowed[EffectiveTier(pkg)] {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Verify checks whether an installed package exists on disk and contains its vital file (if declared).
func Verify(repoRoot string, m *Manifest, packageName string) error {
	if m == nil {
		return fmt.Errorf("%w: nil manifest", ErrInvalidManifest)
	}
	pkg, ok := m.Packages[packageName]
	if !ok {
		return fmt.Errorf("%w: %s", ErrPackageNotFound, packageName)
	}
	installRel, err := cleanSafeRelPath(pkg.InstallDir)
	if err != nil {
		return err
	}
	installAbs := filepath.Join(repoRoot, filepath.FromSlash(installRel))
	info, err := os.Stat(installAbs)
	if err != nil {
		return fmt.Errorf("lasset: package %s install_dir missing: %w", packageName, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("lasset: package %s install_dir %s is not a directory", packageName, installAbs)
	}
	if vital := strings.TrimSpace(pkg.VitalFile); vital != "" {
		vitalRel, err := cleanSafeRelPath(vital)
		if err != nil {
			return err
		}
		vitalAbs := filepath.Join(installAbs, filepath.FromSlash(vitalRel))
		if _, err := os.Stat(vitalAbs); err != nil {
			return fmt.Errorf("lasset: package %s vital_file %s missing: %w", packageName, vital, err)
		}
	}
	return nil
}

// Fetch downloads, SHA-256 verifies, and safely extracts a manifest package into repoRoot.
func Fetch(ctx context.Context, m *Manifest, opts FetchOptions) (*FetchResult, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil manifest", ErrInvalidManifest)
	}
	pkg, ok := m.Packages[opts.PackageName]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrPackageNotFound, opts.PackageName)
	}
	if strings.EqualFold(strings.TrimSpace(pkg.Status), "pending") {
		return nil, fmt.Errorf("lasset: package %s is pending (fallback=%s)", opts.PackageName, pkg.Fallback)
	}
	installRel, err := cleanSafeRelPath(pkg.InstallDir)
	if err != nil {
		return nil, err
	}
	installAbs := filepath.Join(opts.RepoRoot, filepath.FromSlash(installRel))
	if !opts.Force && Verify(opts.RepoRoot, m, opts.PackageName) == nil {
		return &FetchResult{
			PackageName: opts.PackageName,
			InstallDir:  installAbs,
			SHA256:      strings.ToLower(strings.TrimSpace(pkg.SHA256)),
			Skipped:     true,
		}, nil
	}

	mirrors := ResolveMirrors(m.Mirrors, opts.EnvLookup, opts.MirrorOverride)
	if len(mirrors) == 0 {
		return nil, fmt.Errorf("%w: no valid HTTP(S) mirror configured", ErrNoMirrorSucceeded)
	}

	client := opts.HTTPClient
	if client == nil {
		client = netguard.NewSafeHTTPClient(5*time.Minute, netguard.Policy{
			MaxRedirects:                    5,
			BlockExternalToInternalRedirect: true,
			StripAuthOnCrossHostRedirect:    true,
		})
	}
	maxArchive := opts.MaxArchiveBytes
	if maxArchive <= 0 {
		maxArchive = DefaultMaxArchiveBytes
	}
	maxExtracted := opts.MaxExtractedBytes
	if maxExtracted <= 0 {
		maxExtracted = DefaultMaxExtractedFileBytes
	}

	archiveRel, archErr := cleanSafeRelPath(pkg.Archive)
	if archErr != nil || strings.ContainsAny(archiveRel, "@?#") {
		return nil, fmt.Errorf("%w: unsafe archive path %q", ErrUnsafeArchivePath, pkg.Archive)
	}

	tmpDir, err := os.MkdirTemp("", "solum-lasset-*")
	if err != nil {
		return nil, fmt.Errorf("lasset: create temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	archivePath := filepath.Join(tmpDir, "archive.tar.gz")
	expectedSHA := strings.ToLower(strings.TrimSpace(pkg.SHA256))

	var (
		mirrorUsed string
		bytesRead  int64
		mirrorErrs []string
	)
	for _, base := range mirrors {
		downloadURL := base + "/" + strings.TrimLeft(archiveRel, "/")
		gotSHA, n, dlErr := downloadAndHash(ctx, client, downloadURL, archivePath, maxArchive)
		if dlErr != nil {
			mirrorErrs = append(mirrorErrs, fmt.Sprintf("%s: %v", netguard.RedactURL(base), dlErr))
			continue
		}
		if gotSHA != expectedSHA {
			return nil, fmt.Errorf("%w: %s from %s: got %s, want %s", ErrChecksumMismatch, opts.PackageName, netguard.RedactURL(base), gotSHA, expectedSHA)
		}
		mirrorUsed = base
		bytesRead = n
		break
	}
	if mirrorUsed == "" {
		return nil, fmt.Errorf("%w: %s", ErrNoMirrorSucceeded, strings.Join(mirrorErrs, "; "))
	}

	filesCount, err := extractTarGzSafely(archivePath, installAbs, maxExtracted)
	if err != nil {
		return nil, err
	}

	return &FetchResult{
		PackageName: opts.PackageName,
		InstallDir:  installAbs,
		MirrorUsed:  mirrorUsed,
		SHA256:      expectedSHA,
		BytesRead:   bytesRead,
		FilesCount:  filesCount,
	}, nil
}

// Pack deterministically packages a manifest package's install_dir into a .tar.gz archive
// and optionally updates the manifest file atomically with the new sha256, size, and file count.
func Pack(m *Manifest, opts PackOptions) (*PackResult, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil manifest", ErrInvalidManifest)
	}
	pkg, ok := m.Packages[opts.PackageName]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrPackageNotFound, opts.PackageName)
	}
	installRel, err := cleanSafeRelPath(pkg.InstallDir)
	if err != nil {
		return nil, err
	}
	installAbs := filepath.Join(opts.RepoRoot, filepath.FromSlash(installRel))
	info, err := os.Stat(installAbs)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("lasset: source directory missing: %s", installAbs)
	}

	outDir := opts.OutputDir
	if outDir == "" {
		outDir = filepath.Join(opts.RepoRoot, "assets")
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return nil, fmt.Errorf("lasset: mkdir %s: %w", outDir, err)
	}
	archiveName := filepath.Base(strings.TrimSpace(pkg.Archive))
	if archiveName == "" || archiveName == "." || archiveName == "/" {
		archiveName = opts.PackageName + "_assets.tar.gz"
	}
	archivePath := filepath.Join(outDir, archiveName)

	var relFiles []string
	if err := filepath.WalkDir(installAbs, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == installAbs {
			return nil
		}
		base := d.Name()
		if isProtectedOrMetadataFilename(base) {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink not allowed in packed asset tree: %s", ErrUnsafeArchivePath, p)
		}
		if d.IsDir() {
			return nil
		}
		rel, relErr := filepath.Rel(installAbs, p)
		if relErr != nil {
			return relErr
		}
		relFiles = append(relFiles, filepath.ToSlash(rel))
		return nil
	}); err != nil {
		return nil, err
	}
	sort.Strings(relFiles)

	tmpArchive := archivePath + ".tmp"
	sumHex, sizeBytes, err := writeDeterministicTarGz(tmpArchive, installAbs, relFiles, opts.SourceEpochSec)
	if err != nil {
		_ = os.Remove(tmpArchive)
		return nil, err
	}
	if err := os.Rename(tmpArchive, archivePath); err != nil {
		_ = os.Remove(tmpArchive)
		return nil, err
	}

	sizeMB := float64(int64(float64(sizeBytes)/(1024.0*1024.0)*100+0.5)) / 100.0

	if opts.UpdateManifest {
		pkg.SHA256 = sumHex
		pkg.SizeBytes = sizeBytes
		pkg.SizeMB = sizeMB
		pkg.FileCount = len(relFiles)
		pkg.Archive = archiveName
		if strings.TrimSpace(pkg.Status) == "" || strings.EqualFold(pkg.Status, "pending") {
			pkg.Status = "ready"
		}
		m.Packages[opts.PackageName] = pkg

		mPath := opts.ManifestPath
		if mPath == "" {
			mPath = filepath.Join(opts.RepoRoot, DefaultManifestRelPath)
		}
		encoded, encErr := json.MarshalIndent(m, "", "  ")
		if encErr != nil {
			return nil, encErr
		}
		encoded = append(encoded, '\n')
		if err := atomicfile.WriteFile(mPath, encoded, 0o750, 0o644); err != nil {
			return nil, fmt.Errorf("lasset: write updated manifest %s: %w", mPath, err)
		}
	}

	return &PackResult{
		PackageName: opts.PackageName,
		ArchivePath: archivePath,
		SHA256:      sumHex,
		SizeBytes:   sizeBytes,
		SizeMB:      sizeMB,
		FileCount:   len(relFiles),
	}, nil
}

func writeDeterministicTarGz(destPath, installAbs string, relFiles []string, sourceEpochSec int64) (sumHex string, sizeBytes int64, retErr error) {
	f, err := os.OpenFile(filepath.Clean(destPath), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // G304: destPath built from validated archivePath
	if err != nil {
		return "", 0, fmt.Errorf("lasset: create temp archive: %w", err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()

	h := sha256.New()
	gw, err := gzip.NewWriterLevel(io.MultiWriter(f, h), gzip.BestCompression)
	if err != nil {
		return "", 0, err
	}
	modTime := time.Unix(sourceEpochSec, 0).UTC()
	gw.ModTime = modTime
	tw := tar.NewWriter(gw)

	var writeErr error
	for _, rel := range relFiles {
		srcPath := filepath.Join(installAbs, filepath.FromSlash(rel))
		st, statErr := os.Stat(srcPath)
		if statErr != nil {
			writeErr = statErr
			break
		}
		hdr := &tar.Header{
			Typeflag: tar.TypeReg,
			Name:     rel,
			Size:     st.Size(),
			Mode:     0o644,
			ModTime:  modTime,
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			Format:   tar.FormatUSTAR,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			writeErr = err
			break
		}
		sf, openErr := os.Open(filepath.Clean(srcPath)) //nolint:gosec // G304: srcPath walked within installAbs
		if openErr != nil {
			writeErr = openErr
			break
		}
		_, copyErr := io.Copy(tw, sf)
		closeErr := sf.Close()
		if copyErr != nil {
			writeErr = copyErr
			break
		}
		if closeErr != nil {
			writeErr = closeErr
			break
		}
	}

	twErr := tw.Close()
	gwErr := gw.Close()
	if writeErr != nil {
		return "", 0, errors.Join(writeErr, twErr, gwErr)
	}
	if twErr != nil {
		return "", 0, errors.Join(twErr, gwErr)
	}
	if gwErr != nil {
		return "", 0, gwErr
	}
	if err := f.Sync(); err != nil {
		return "", 0, err
	}
	st, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), st.Size(), nil
}

func downloadAndHash(ctx context.Context, client *http.Client, url, dest string, maxBytes int64) (string, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return "", 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	out, err := os.OpenFile(filepath.Clean(dest), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // G304: dest is caller-managed temp path
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = out.Close() }()

	h := sha256.New()
	limited := io.LimitReader(resp.Body, maxBytes+1)
	n, err := io.Copy(io.MultiWriter(out, h), limited)
	if err != nil {
		return "", 0, err
	}
	if n > maxBytes {
		return "", 0, fmt.Errorf("archive exceeds max allowed size %d bytes", maxBytes)
	}
	if err := out.Sync(); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func extractTarGzSafely(archivePath, installAbs string, maxFileBytes int64) (extracted int, retErr error) {
	f, err := os.Open(filepath.Clean(archivePath)) //nolint:gosec // G304: verified temp archive path
	if err != nil {
		return 0, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return 0, fmt.Errorf("lasset: open gzip: %w", err)
	}
	defer func() {
		if cerr := gr.Close(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()

	if err := os.MkdirAll(installAbs, 0o750); err != nil {
		return 0, fmt.Errorf("lasset: mkdir %s: %w", installAbs, err)
	}
	cleanRoot := filepath.Clean(installAbs)
	installRoot, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return 0, fmt.Errorf("lasset: open install root %s: %w", cleanRoot, err)
	}
	defer func() {
		if cerr := installRoot.Close(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()

	maxTotalBytes := int64(math.MaxInt64)
	if maxFileBytes <= math.MaxInt64/4 {
		maxTotalBytes = maxFileBytes * 4
	}
	if maxTotalBytes < DefaultMaxArchiveBytes {
		maxTotalBytes = DefaultMaxArchiveBytes
	}
	var totalExtracted int64

	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("lasset: read tar header: %w", err)
		}

		// Reject symlinks and hardlinks outright to prevent symlink escape attacks.
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return 0, fmt.Errorf("%w: link entry %q is forbidden", ErrUnsafeArchivePath, hdr.Name)
		}

		rel, err := cleanSafeRelPath(hdr.Name)
		if err != nil {
			return 0, err
		}
		if rel == "." || rel == "" {
			continue
		}

		base := path.Base(rel)
		if isProtectedFilename(base) {
			return 0, fmt.Errorf("%w: entry %q targets protected file %q", ErrProtectedFile, hdr.Name, base)
		}
		if strings.HasPrefix(base, "._") || strings.EqualFold(base, ".DS_Store") {
			continue
		}

		target := filepath.Join(cleanRoot, filepath.FromSlash(rel))
		if !isWithinRoot(cleanRoot, target) {
			return 0, fmt.Errorf("%w: entry %q escapes %s", ErrUnsafeArchivePath, hdr.Name, cleanRoot)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := mkdirAllInRoot(installRoot, rel); err != nil {
				return 0, err
			}
		case tar.TypeReg:
			if hdr.Size > maxFileBytes {
				return 0, fmt.Errorf("lasset: entry %q size %d exceeds max %d", hdr.Name, hdr.Size, maxFileBytes)
			}
			if parent := path.Dir(rel); parent != "." && parent != "" {
				if err := mkdirAllInRoot(installRoot, parent); err != nil {
					return 0, err
				}
			}
			out, err := installRoot.OpenFile(rel, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if err != nil {
				return 0, err
			}
			remaining := maxTotalBytes - totalExtracted
			perFileCap := maxFileBytes
			if remaining < perFileCap {
				perFileCap = remaining
			}
			if perFileCap < 0 {
				_ = out.Close()
				return 0, fmt.Errorf("lasset: archive extracted total exceeds max %d bytes", maxTotalBytes)
			}
			n, copyErr := io.Copy(out, io.LimitReader(tr, perFileCap+1))
			closeErr := out.Close()
			if copyErr != nil {
				return 0, copyErr
			}
			if closeErr != nil {
				return 0, closeErr
			}
			if n > maxFileBytes {
				if remErr := installRoot.Remove(rel); remErr != nil {
					return 0, fmt.Errorf("lasset: extracted %q exceeded max %d bytes (cleanup: %w)", hdr.Name, maxFileBytes, remErr)
				}
				return 0, fmt.Errorf("lasset: extracted %q exceeded max %d bytes", hdr.Name, maxFileBytes)
			}
			totalExtracted += n
			if totalExtracted > maxTotalBytes {
				if remErr := installRoot.Remove(rel); remErr != nil {
					return 0, fmt.Errorf("lasset: archive extracted total exceeded max %d bytes (cleanup: %w)", maxTotalBytes, remErr)
				}
				return 0, fmt.Errorf("lasset: archive extracted total exceeded max %d bytes", maxTotalBytes)
			}
			extracted++
		}
	}
	return extracted, nil
}

func isProtectedFilename(base string) bool {
	trimmed := strings.TrimRight(base, ". ")
	if _, ok := ProtectedFilenames[base]; ok {
		return true
	}
	if _, ok := ProtectedFilenames[trimmed]; ok {
		return true
	}
	for name := range ProtectedFilenames {
		if strings.EqualFold(name, base) || strings.EqualFold(name, trimmed) {
			return true
		}
	}
	return false
}

func mkdirAllInRoot(root *os.Root, relSlash string) error {
	parts := strings.Split(relSlash, "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if err := root.Mkdir(cur, 0o750); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}

func cleanSafeRelPath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%w: empty path", ErrUnsafeArchivePath)
	}
	if strings.Contains(raw, "\\") {
		return "", fmt.Errorf("%w: backslash in path %q", ErrUnsafeArchivePath, raw)
	}
	if strings.HasPrefix(raw, "/") || (len(raw) >= 2 && raw[1] == ':') {
		return "", fmt.Errorf("%w: absolute path %q", ErrUnsafeArchivePath, raw)
	}
	cleaned := path.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: traversal path %q", ErrUnsafeArchivePath, raw)
	}
	return cleaned, nil
}

func isWithinRoot(cleanRoot, target string) bool {
	rel, err := filepath.Rel(cleanRoot, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func isProtectedOrMetadataFilename(name string) bool {
	if isProtectedFilename(name) {
		return true
	}
	return strings.EqualFold(name, ".DS_Store") || strings.HasPrefix(name, "._")
}
