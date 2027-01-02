// Package mcp provides a business-neutral MCP Streamable HTTP (2024-11-05 .. 2026-01-26)
// server, OAuth 2.1 / RFC 9728 JWT/JWKS verifier, tenant-isolated SessionStore & JobStore,
// SSE notifications/tools/list_changed broadcaster, and federated CompositeDispatcher.
package mcp

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// ProtocolVersionLatest is the canonical MCP Streamable HTTP version.
	ProtocolVersionLatest = "2026-01-26"
	// ProtocolVersion20260126 identifies the 2026-01-26 Streamable HTTP protocol revision.
	ProtocolVersion20260126 = "2026-01-26"
	// ProtocolVersion20250618 supports 2025-06-18 Streamable HTTP clients.
	ProtocolVersion20250618 = "2025-06-18"
	// ProtocolVersion20251125 matches the version emitted by Gemini Web Connected Apps.
	ProtocolVersion20251125 = "2025-11-25"
	// ProtocolVersion20250326 supports intermediate Streamable HTTP clients.
	ProtocolVersion20250326 = "2025-03-26"
	// ProtocolVersionCompat is the backward-compatible MCP protocol version.
	ProtocolVersionCompat = "2024-11-05"

	// HeaderSessionID carries the opaque 128-bit MCP session identifier.
	HeaderSessionID = "Mcp-Session-Id"
	// HeaderActiveSessionID selects the target node in a recursive Session tree.
	HeaderActiveSessionID = "X-MCP-Active-Session-Id"
	// HeaderProtocolVersion carries the negotiated MCP protocol version.
	HeaderProtocolVersion = "MCP-Protocol-Version"

	// DefaultMaxBodyBytes caps incoming JSON-RPC payloads at 4 MiB.
	DefaultMaxBodyBytes int64 = 4 << 20
	// DefaultSessionTTL bounds idle remote workspace sessions.
	DefaultSessionTTL = 30 * time.Minute
	// DefaultMaxSessions caps concurrent in-memory MCP sessions to prevent unbounded growth.
	DefaultMaxSessions = 4096
	// DefaultMaxSessionsPerTenant prevents one tenant from exhausting or evicting other tenants' sessions.
	DefaultMaxSessionsPerTenant = 256
	// DefaultJobTTL bounds how long async MCP jobs are retained in memory.
	DefaultJobTTL = 1 * time.Hour
	// DefaultMaxJobs caps concurrent in-memory async MCP jobs to prevent unbounded growth.
	DefaultMaxJobs = 4096
	// DefaultMaxJobsPerTenant prevents one tenant from exhausting or evicting other tenants' async jobs.
	DefaultMaxJobsPerTenant = 256
	// DefaultSyncBudget is the fast-ack threshold before switching to async job polling.
	DefaultSyncBudget = 2 * time.Second

	contentTypeJSON      = "application/json"
	jsonRPCVersion       = "2.0"
	fieldError           = "error"
	fieldMessage         = "message"
	fieldProtocolVersion = "protocolVersion"
	fieldCapabilities    = "capabilities"
	fieldName            = "name"
	fieldVersion         = "version"
	schemeHTTP           = "http"
	schemeHTTPS          = "https"
	methodToolsList      = "tools/list"
)

const defaultServerVersion = "dev"

type principalContextKey struct{}

// WithPrincipal binds an already-verified Principal to ctx for outer gateway middleware integration.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFromContext extracts a pre-verified Principal bound via WithPrincipal.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	return p, ok
}

var (
	// ErrUnauthorized indicates missing, invalid, expired, or audience-mismatched credentials.
	ErrUnauthorized = errors.New("unauthorized remote mcp request")
	// ErrForbiddenScope indicates a token lacks required MCP scope or carries forbidden internal scopes.
	ErrForbiddenScope = errors.New("forbidden token scope")
	// ErrSessionNotFound indicates an unknown or expired MCP session.
	ErrSessionNotFound = errors.New("mcp session not found")
	// ErrSessionCrossTenant indicates a caller attempted to access another tenant's session.
	ErrSessionCrossTenant = errors.New("cross-tenant session access denied")
	// ErrJobNotFound indicates an unknown or cross-tenant async job ID.
	ErrJobNotFound = errors.New("async job not found")
)

// DefaultAllowedRoles returns the default hierarchical OIDC role set
// (`admin`, `operator`, `builder`, `viewer`) for console/editor MCP surfaces.
func DefaultAllowedRoles() []string {
	return []string{"admin", "operator", "builder", "viewer"}
}

// Principal describes the verified caller identity extracted from an OAuth 2.1 Bearer JWT.
type Principal struct {
	Subject  string
	ClientID string
	Audience []string
	Scopes   []string
}

// HasScope reports whether the principal holds scope or wildcard "*".
func (p Principal) HasScope(scope string) bool {
	for _, s := range p.Scopes {
		if s == "*" || s == scope {
			return true
		}
	}
	return false
}

// HasAnyMCPScope reports whether the principal holds wildcard "*" or at least one "mcp:*" scope.
func (p Principal) HasAnyMCPScope() bool {
	for _, s := range p.Scopes {
		trimmed := strings.TrimSpace(s)
		if trimmed == "*" || strings.HasPrefix(trimmed, "mcp:") {
			return true
		}
	}
	return false
}

// TokenValidator validates a raw Bearer token and returns the authenticated Principal.
type TokenValidator interface {
	ValidateToken(ctx context.Context, rawToken string) (Principal, error)
}

// JWTValidatorConfig configures the built-in OAuth 2.1 RS256/HS256 JWT validator.
type JWTValidatorConfig struct {
	RSAPublicKey           *rsa.PublicKey
	JWKSProvider           *JWKSKeyProvider
	JWKSHTTPClient         *http.Client
	HMACSecret             []byte
	ExpectedIssuer         string
	ExpectedAudience       string
	JWKSURL                string
	ForbiddenScopes        []string
	JWKSRefreshInterval    time.Duration
	JWKSMinRefreshCooldown time.Duration
	ForbidInternalScopes   bool
}

// JWTValidator validates RS256 or HS256 OAuth 2.1 JWTs with strict RFC 8707 audience checks.
type JWTValidator struct {
	rsaPublicKey         *rsa.PublicKey
	jwksProvider         *JWKSKeyProvider
	hmacSecret           []byte
	expectedIssuer       string
	expectedAud          string
	forbiddenScopes      []string
	forbidInternalScopes bool
}

// NewJWTValidator constructs a fail-closed JWTValidator.
func NewJWTValidator(cfg JWTValidatorConfig) *JWTValidator {
	forbidden := slices.Clone(cfg.ForbiddenScopes)
	jwksProvider := cfg.JWKSProvider
	if jwksProvider == nil && strings.TrimSpace(cfg.JWKSURL) != "" {
		jwksProvider = NewJWKSKeyProvider(JWKSProviderConfig{
			JWKSURL:            cfg.JWKSURL,
			RefreshInterval:    cfg.JWKSRefreshInterval,
			MinRefreshCooldown: cfg.JWKSMinRefreshCooldown,
			HTTPClient:         cfg.JWKSHTTPClient,
		})
	}
	return &JWTValidator{
		rsaPublicKey:         cfg.RSAPublicKey,
		jwksProvider:         jwksProvider,
		hmacSecret:           slices.Clone(cfg.HMACSecret),
		expectedIssuer:       strings.TrimSpace(cfg.ExpectedIssuer),
		expectedAud:          strings.TrimSpace(cfg.ExpectedAudience),
		forbiddenScopes:      forbidden,
		forbidInternalScopes: cfg.ForbidInternalScopes,
	}
}

type mcpClaims struct {
	Scope    string `json:"scope,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	jwt.RegisteredClaims
	Scopes []string `json:"scopes,omitempty"`
}

// ValidateToken verifies signature, expiry, issuer, RFC 8707 audience, and forbidden internal scopes.
func (v *JWTValidator) ValidateToken(ctx context.Context, rawToken string) (Principal, error) {
	if strings.TrimSpace(rawToken) == "" {
		return Principal{}, ErrUnauthorized
	}
	hasRSA := v.jwksProvider != nil || v.rsaPublicKey != nil
	var validMethods []string
	if hasRSA {
		validMethods = []string{jwt.SigningMethodRS256.Alg()}
	} else if len(v.hmacSecret) > 0 {
		validMethods = []string{jwt.SigningMethodHS256.Alg()}
	} else {
		return Principal{}, fmt.Errorf("%w: no jwt verification key configured", ErrUnauthorized)
	}
	claims := &mcpClaims{}
	opts := []jwt.ParserOption{
		jwt.WithValidMethods(validMethods),
		jwt.WithExpirationRequired(),
	}
	if v.expectedIssuer != "" {
		opts = append(opts, jwt.WithIssuer(v.expectedIssuer))
	}
	if v.expectedAud != "" {
		opts = append(opts, jwt.WithAudience(v.expectedAud))
	}

	tok, err := jwt.ParseWithClaims(rawToken, claims, func(token *jwt.Token) (any, error) {
		switch token.Method.Alg() {
		case jwt.SigningMethodRS256.Alg():
			if v.jwksProvider != nil {
				kid, ok := token.Header["kid"].(string)
				if !ok {
					kid = ""
				}
				return v.jwksProvider.ResolveKey(ctx, strings.TrimSpace(kid))
			}
			if v.rsaPublicKey == nil {
				return nil, ErrUnauthorized
			}
			return v.rsaPublicKey, nil
		case jwt.SigningMethodHS256.Alg():
			if hasRSA || len(v.hmacSecret) == 0 {
				return nil, ErrUnauthorized
			}
			return v.hmacSecret, nil
		default:
			return nil, ErrUnauthorized
		}
	}, opts...)
	if err != nil || !tok.Valid || strings.TrimSpace(claims.Subject) == "" {
		return Principal{}, fmt.Errorf("%w: invalid jwt", ErrUnauthorized)
	}

	scopes := collectScopes(claims.Scope, claims.Scopes)
	for _, s := range scopes {
		if v.isForbiddenScope(s) {
			return Principal{}, fmt.Errorf("%w: internal scope %q not allowed on external mcp token", ErrForbiddenScope, s)
		}
	}

	return Principal{
		Subject:  claims.Subject,
		Audience: []string(claims.Audience),
		Scopes:   scopes,
		ClientID: claims.ClientID,
	}, nil
}

func (v *JWTValidator) isForbiddenScope(scope string) bool {
	lower := strings.ToLower(strings.TrimSpace(scope))
	if lower == "" {
		return false
	}
	for _, forbidden := range v.forbiddenScopes {
		if strings.ToLower(strings.TrimSpace(forbidden)) == lower {
			return true
		}
	}
	if v.forbidInternalScopes {
		if lower == "admin" ||
			strings.HasPrefix(lower, "admin.") ||
			strings.HasPrefix(lower, "admin:") ||
			strings.HasSuffix(lower, ":admin") ||
			strings.HasPrefix(lower, "services.") {
			return true
		}
	}
	return false
}

func collectScopes(scopeStr string, scopeList []string) []string {
	out := make([]string, 0, len(scopeList)+4)
	for _, s := range strings.Fields(scopeStr) {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, s := range scopeList {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" && !slices.Contains(out, trimmed) {
			out = append(out, trimmed)
		}
	}
	return out
}

// Session represents a tenant-isolated remote MCP workspace session.
type Session struct {
	CreatedAt       time.Time `json:"created_at"`
	LastAccessedAt  time.Time `json:"last_accessed_at"`
	ID              string    `json:"session_id"`
	TenantSub       string    `json:"tenant_sub"`
	WorkspaceID     string    `json:"workspace_id"`
	ProtocolVersion string    `json:"protocol_version"`
	PinnedProfiles  []string  `json:"pinned_profiles,omitempty"`
}

// SessionStore manages tenant-isolated MCP sessions in memory with bounded capacity,
// injectable clock, TTL eviction, and eviction callbacks (FIND-254-10 / FIND-254-12).
type SessionStore struct {
	clock        func() time.Time
	onEvict      func(tenantSub, sessionID string)
	sessions     map[string]*Session
	ttl          time.Duration
	maxSessions  int
	maxPerTenant int
	mu           sync.RWMutex
}

type evictedSession struct {
	tenantSub string
	sessionID string
}

// NewSessionStore constructs a SessionStore with the given idle TTL.
func NewSessionStore(ttl time.Duration) *SessionStore {
	return NewSessionStoreWithOptions(ttl, DefaultMaxSessions, nil)
}

// NewSessionStoreWithOptions constructs a SessionStore with explicit TTL, max capacity, and clock.
func NewSessionStoreWithOptions(ttl time.Duration, maxSessions int, clock func() time.Time) *SessionStore {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	if clock == nil {
		clock = time.Now
	}
	perTenant := min(DefaultMaxSessionsPerTenant, maxSessions)
	return &SessionStore{
		clock:        clock,
		sessions:     make(map[string]*Session),
		ttl:          ttl,
		maxSessions:  maxSessions,
		maxPerTenant: perTenant,
	}
}

// SetOnEvict registers a callback invoked (outside locks) whenever a session is evicted due
// to TTL expiration or capacity pressure, replacing any previously registered callback.
func (s *SessionStore) SetOnEvict(fn func(tenantSub, sessionID string)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.onEvict = fn
	s.mu.Unlock()
}

// AddOnEvict chains fn with any existing eviction callback so callers sharing a
// SessionStore do not clobber each other's cleanup hooks.
func (s *SessionStore) AddOnEvict(fn func(tenantSub, sessionID string)) {
	if s == nil || fn == nil {
		return
	}
	s.mu.Lock()
	prev := s.onEvict
	if prev == nil {
		s.onEvict = fn
	} else {
		s.onEvict = func(tenantSub, sessionID string) {
			prev(tenantSub, sessionID)
			fn(tenantSub, sessionID)
		}
	}
	s.mu.Unlock()
}

// SetClock injects a custom clock for deterministic TTL expiration testing.
func (s *SessionStore) SetClock(clock func() time.Time) {
	if s == nil || clock == nil {
		return
	}
	s.mu.Lock()
	s.clock = clock
	s.mu.Unlock()
}

// SetMaxSessions updates the upper bound on active sessions retained by the store.
func (s *SessionStore) SetMaxSessions(maxSessions int) {
	if s == nil || maxSessions <= 0 {
		return
	}
	s.mu.Lock()
	s.maxSessions = maxSessions
	s.mu.Unlock()
}

// Len returns the number of currently stored sessions.
func (s *SessionStore) Len() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

func (s *SessionStore) nowUTC() time.Time {
	if s.clock != nil {
		return s.clock().UTC()
	}
	return time.Now().UTC()
}

// Create allocates a new cryptographically random 128-bit session bound to tenantSub.
func (s *SessionStore) Create(tenantSub, protocolVersion string, pinnedProfiles []string) (*Session, error) {
	id, err := randomHex128()
	if err != nil {
		return nil, fmt.Errorf("generate session id: %w", err)
	}
	wsID, err := randomHex128()
	if err != nil {
		return nil, fmt.Errorf("generate workspace id: %w", err)
	}

	s.mu.Lock()
	now := s.nowUTC()
	evicted := s.evictExpiredLocked(now)
	if s.maxPerTenant > 0 {
		if tenantCount, oldestTenantID, oldestTenantSess := s.tenantStatsLocked(tenantSub); tenantCount >= s.maxPerTenant && oldestTenantSess != nil {
			delete(s.sessions, oldestTenantID)
			evicted = append(evicted, evictedSession{tenantSub: oldestTenantSess.TenantSub, sessionID: oldestTenantID})
		}
	}
	if s.maxSessions > 0 && len(s.sessions) >= s.maxSessions {
		if oldestID, oldestSess := s.findOldestLocked(); oldestSess != nil {
			delete(s.sessions, oldestID)
			evicted = append(evicted, evictedSession{tenantSub: oldestSess.TenantSub, sessionID: oldestID})
		}
	}
	sess := &Session{
		ID:              id,
		TenantSub:       tenantSub,
		WorkspaceID:     "ws_" + wsID[:16],
		ProtocolVersion: protocolVersion,
		PinnedProfiles:  slices.Clone(pinnedProfiles),
		CreatedAt:       now,
		LastAccessedAt:  now,
	}
	s.sessions[id] = sess
	onEvict := s.onEvict
	copied := *sess
	copied.PinnedProfiles = slices.Clone(sess.PinnedProfiles)
	s.mu.Unlock()

	if onEvict != nil {
		for _, ev := range evicted {
			onEvict(ev.tenantSub, ev.sessionID)
		}
	}
	return &copied, nil
}

// Resolve retrieves a session and enforces strict tenant ownership (NEG-247-02).
func (s *SessionStore) Resolve(sessionID, tenantSub string) (*Session, error) {
	s.mu.Lock()
	now := s.nowUTC()
	sess, ok := s.sessions[sessionID]
	if !ok {
		s.mu.Unlock()
		return nil, ErrSessionNotFound
	}
	if now.Sub(sess.LastAccessedAt) > s.ttl {
		expiredTenant := sess.TenantSub
		delete(s.sessions, sessionID)
		onEvict := s.onEvict
		s.mu.Unlock()
		if onEvict != nil {
			onEvict(expiredTenant, sessionID)
		}
		return nil, ErrSessionNotFound
	}
	if sess.TenantSub != tenantSub {
		s.mu.Unlock()
		return nil, ErrSessionCrossTenant
	}
	sess.LastAccessedAt = now
	copied := *sess
	copied.PinnedProfiles = slices.Clone(sess.PinnedProfiles)
	s.mu.Unlock()
	return &copied, nil
}

// Delete terminates a session only if owned by tenantSub.
func (s *SessionStore) Delete(sessionID, tenantSub string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return ErrSessionNotFound
	}
	if sess.TenantSub != tenantSub {
		return ErrSessionCrossTenant
	}
	delete(s.sessions, sessionID)
	return nil
}

// EvictExpired sweeps expired sessions deterministically and triggers OnEvict callbacks.
func (s *SessionStore) EvictExpired() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	now := s.nowUTC()
	evicted := s.evictExpiredLocked(now)
	onEvict := s.onEvict
	s.mu.Unlock()

	if onEvict != nil {
		for _, ev := range evicted {
			onEvict(ev.tenantSub, ev.sessionID)
		}
	}
	return len(evicted)
}

func (s *SessionStore) evictExpiredLocked(now time.Time) []evictedSession {
	var evicted []evictedSession
	for id, sess := range s.sessions {
		if now.Sub(sess.LastAccessedAt) > s.ttl {
			delete(s.sessions, id)
			evicted = append(evicted, evictedSession{tenantSub: sess.TenantSub, sessionID: id})
		}
	}
	return evicted
}

func (s *SessionStore) tenantStatsLocked(tenantSub string) (int, string, *Session) {
	count := 0
	var oldestID string
	var oldest *Session
	for id, sess := range s.sessions {
		if sess.TenantSub != tenantSub {
			continue
		}
		count++
		if oldest == nil || sess.LastAccessedAt.Before(oldest.LastAccessedAt) {
			oldestID = id
			oldest = sess
		}
	}
	return count, oldestID, oldest
}

func (s *SessionStore) findOldestLocked() (string, *Session) {
	var oldestID string
	var oldest *Session
	for id, sess := range s.sessions {
		if oldest == nil || sess.LastAccessedAt.Before(oldest.LastAccessedAt) {
			oldestID = id
			oldest = sess
		}
	}
	return oldestID, oldest
}

// AsyncJobStatus represents the lifecycle state of a fast-ack async MCP job.
type AsyncJobStatus string

const (
	// JobStatusRunning indicates the background task is in progress.
	JobStatusRunning AsyncJobStatus = "running"
	// JobStatusSucceeded indicates the background task completed cleanly.
	JobStatusSucceeded AsyncJobStatus = "succeeded"
	// JobStatusFailed indicates the background task failed with structured diagnostics.
	JobStatusFailed AsyncJobStatus = "failed"
)

// AsyncJob records a tenant-scoped long-running MCP tool execution.
type AsyncJob struct {
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	Result      any            `json:"result,omitempty"`
	ID          string         `json:"job_id"`
	TenantSub   string         `json:"-"`
	WorkspaceID string         `json:"workspace_id"`
	ToolName    string         `json:"tool_name"`
	Status      AsyncJobStatus `json:"status"`
	Stage       string         `json:"stage,omitempty"`
	ErrorText   string         `json:"error,omitempty"`
	PollAfterMs int            `json:"poll_after_ms,omitempty"`
}

// JobStore tracks tenant-scoped async jobs for the <2s fast-ack MCP contract with
// bounded capacity, TTL eviction, and injectable clock (FIND-254-10 / CHAOS-254-03).
type JobStore struct {
	clock        func() time.Time
	jobs         map[string]*AsyncJob
	ttl          time.Duration
	maxJobs      int
	maxPerTenant int
	mu           sync.RWMutex
}

// NewJobStore creates an empty JobStore with default TTL and capacity bounds.
func NewJobStore() *JobStore {
	return NewJobStoreWithOptions(DefaultJobTTL, DefaultMaxJobs, nil)
}

// NewJobStoreWithOptions creates a JobStore with explicit TTL, max capacity, and clock.
func NewJobStoreWithOptions(ttl time.Duration, maxJobs int, clock func() time.Time) *JobStore {
	if ttl <= 0 {
		ttl = DefaultJobTTL
	}
	if maxJobs <= 0 {
		maxJobs = DefaultMaxJobs
	}
	if clock == nil {
		clock = time.Now
	}
	perTenant := min(DefaultMaxJobsPerTenant, maxJobs)
	return &JobStore{
		clock:        clock,
		jobs:         make(map[string]*AsyncJob),
		ttl:          ttl,
		maxJobs:      maxJobs,
		maxPerTenant: perTenant,
	}
}

// SetRetention configures TTL and maximum job count on an existing JobStore.
func (j *JobStore) SetRetention(ttl time.Duration, maxJobs int) {
	if j == nil {
		return
	}
	j.mu.Lock()
	if ttl > 0 {
		j.ttl = ttl
	}
	if maxJobs > 0 {
		j.maxJobs = maxJobs
		if j.maxPerTenant > maxJobs {
			j.maxPerTenant = maxJobs
		}
	}
	j.mu.Unlock()
}

// SetClock injects a custom clock for deterministic job TTL expiration testing.
func (j *JobStore) SetClock(clock func() time.Time) {
	if j == nil || clock == nil {
		return
	}
	j.mu.Lock()
	j.clock = clock
	j.mu.Unlock()
}

// Len returns the number of jobs currently tracked in memory.
func (j *JobStore) Len() int {
	if j == nil {
		return 0
	}
	j.mu.RLock()
	defer j.mu.RUnlock()
	return len(j.jobs)
}

func (j *JobStore) nowUTC() time.Time {
	if j.clock != nil {
		return j.clock().UTC()
	}
	return time.Now().UTC()
}

// CreateRunning registers a newly launched async job owned by tenantSub.
func (j *JobStore) CreateRunning(tenantSub, workspaceID, toolName, stage string) (*AsyncJob, error) {
	raw, err := randomHex128()
	if err != nil {
		return nil, fmt.Errorf("generate job id: %w", err)
	}
	j.mu.Lock()
	now := j.nowUTC()
	j.evictExpiredLocked(now)
	if j.maxPerTenant > 0 {
		j.evictTenantOverflowLocked(tenantSub)
	}
	if j.maxJobs > 0 && len(j.jobs) >= j.maxJobs {
		j.evictOneOldestLocked()
	}
	job := &AsyncJob{
		ID:          "job_" + raw[:16],
		TenantSub:   tenantSub,
		WorkspaceID: workspaceID,
		ToolName:    toolName,
		Status:      JobStatusRunning,
		Stage:       stage,
		PollAfterMs: 800,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	j.jobs[job.ID] = job
	copied := *job
	j.mu.Unlock()
	return &copied, nil
}

// Complete marks a job succeeded with result.
func (j *JobStore) Complete(jobID string, result any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if job, ok := j.jobs[jobID]; ok {
		job.Status = JobStatusSucceeded
		job.Stage = "done"
		job.Result = result
		job.PollAfterMs = 0
		job.UpdatedAt = j.nowUTC()
	}
}

// Fail marks a job failed with errText.
func (j *JobStore) Fail(jobID, errText string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if job, ok := j.jobs[jobID]; ok {
		job.Status = JobStatusFailed
		job.ErrorText = errText
		job.PollAfterMs = 0
		job.UpdatedAt = j.nowUTC()
	}
}

// Get retrieves a job only if owned by tenantSub; cross-tenant callers or expired jobs receive ErrJobNotFound.
func (j *JobStore) Get(tenantSub, jobID string) (*AsyncJob, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.nowUTC()
	job, ok := j.jobs[jobID]
	if !ok {
		return nil, ErrJobNotFound
	}
	if j.ttl > 0 && now.Sub(job.UpdatedAt) > j.ttl {
		delete(j.jobs, jobID)
		return nil, ErrJobNotFound
	}
	if job.TenantSub != tenantSub {
		return nil, ErrJobNotFound
	}
	copied := *job
	return &copied, nil
}

func (j *JobStore) evictExpiredLocked(now time.Time) {
	if j.ttl <= 0 {
		return
	}
	for id, job := range j.jobs {
		if now.Sub(job.UpdatedAt) > j.ttl {
			delete(j.jobs, id)
		}
	}
}

func (j *JobStore) evictTenantOverflowLocked(tenantSub string) {
	count := 0
	var oldestTerminalID string
	var oldestTerminalAt time.Time
	var oldestAnyID string
	var oldestAnyAt time.Time
	for id, job := range j.jobs {
		if job.TenantSub != tenantSub {
			continue
		}
		count++
		if oldestAnyID == "" || job.UpdatedAt.Before(oldestAnyAt) {
			oldestAnyID = id
			oldestAnyAt = job.UpdatedAt
		}
		if job.Status != JobStatusRunning {
			if oldestTerminalID == "" || job.UpdatedAt.Before(oldestTerminalAt) {
				oldestTerminalID = id
				oldestTerminalAt = job.UpdatedAt
			}
		}
	}
	if count < j.maxPerTenant {
		return
	}
	if oldestTerminalID != "" {
		delete(j.jobs, oldestTerminalID)
		return
	}
	if oldestAnyID != "" {
		delete(j.jobs, oldestAnyID)
	}
}

func (j *JobStore) evictOneOldestLocked() {
	var oldestTerminalID string
	var oldestTerminalAt time.Time
	var oldestAnyID string
	var oldestAnyAt time.Time

	for id, job := range j.jobs {
		if oldestAnyID == "" || job.UpdatedAt.Before(oldestAnyAt) {
			oldestAnyID = id
			oldestAnyAt = job.UpdatedAt
		}
		if job.Status != JobStatusRunning {
			if oldestTerminalID == "" || job.UpdatedAt.Before(oldestTerminalAt) {
				oldestTerminalID = id
				oldestTerminalAt = job.UpdatedAt
			}
		}
	}
	if oldestTerminalID != "" {
		delete(j.jobs, oldestTerminalID)
		return
	}
	if oldestAnyID != "" {
		delete(j.jobs, oldestAnyID)
	}
}
