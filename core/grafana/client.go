// Package grafana provides a client for the Grafana Annotations HTTP API,
// supporting creation, listing, and deletion of annotations.
package grafana

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/solum/core/netguard"
)

// Config holds the configuration for the Grafana API client.
type Config struct {
	// BasicAuth provides username/password credentials for basic authentication.
	BasicAuth *BasicAuthConfig

	// BaseURL is the base URL of the Grafana instance.
	// Defaults to "http://localhost:3000".
	BaseURL string

	// APIKey is a Grafana API key or service account token used for
	// Bearer token authentication. Takes precedence over BasicAuth.
	APIKey string
}

// BasicAuthConfig holds basic authentication credentials.
type BasicAuthConfig struct {
	Username string
	Password string
}

// Annotation represents a Grafana annotation.
type Annotation struct {
	// Text is the annotation body text.
	Text string `json:"text,omitempty"`

	// DashboardUID is the UID of the dashboard associated with the annotation.
	DashboardUID string `json:"dashboardUID,omitempty"`

	// Tags are searchable tags for the annotation.
	Tags []string `json:"tags,omitempty"`

	// ID is the annotation identifier (set by Grafana on responses).
	ID int64 `json:"id,omitempty"`

	// Time is the start time of the annotation in epoch milliseconds.
	Time int64 `json:"time,omitempty"`

	// TimeEnd is the end time of the annotation in epoch milliseconds.
	// If zero, the annotation is a point-in-time event.
	TimeEnd int64 `json:"timeEnd,omitempty"`

	// PanelID is the ID of the panel associated with the annotation.
	PanelID int64 `json:"panelId,omitempty"`
}

// AnnotationQuery defines filters for listing annotations.
type AnnotationQuery struct {
	// DashboardUID filters by dashboard UID.
	DashboardUID string

	// Tags filters annotations by tags.
	Tags []string

	// From is the start of the time range in epoch milliseconds.
	From int64

	// To is the end of the time range in epoch milliseconds.
	To int64

	// Limit is the maximum number of annotations to return.
	Limit int
}

// AnnotationResponse is returned when creating an annotation.
type AnnotationResponse struct {
	// Message is the status message from Grafana.
	Message string `json:"message"`

	// ID is the identifier of the created annotation.
	ID int64 `json:"id"`
}

const maxResponseBodyBytes = 4 << 20 // 4 MiB cap on decoded API responses

// Client is an HTTP client for the Grafana Annotations API.
type Client struct {
	http *http.Client
	cfg  Config
}

// New creates a new Grafana API Client with the provided configuration.
func New(cfg Config) *Client {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "http://localhost:3000"
	}
	// Strip trailing slash for consistent URL building.
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")

	return &Client{
		cfg:  cfg,
		http: netguard.NewSafeHTTPClient(30*time.Second, netguard.Policy{AllowPrivate: true}),
	}
}

// CreateAnnotation creates a new annotation in Grafana via POST /api/annotations.
func (c *Client) CreateAnnotation(ctx context.Context, a Annotation) (*AnnotationResponse, error) {
	body, err := json.Marshal(a)
	if err != nil {
		return nil, fmt.Errorf("grafana: marshal annotation: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/api/annotations", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("grafana: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	c.setAuth(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("grafana: create annotation: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("grafana: create annotation returned status %d: %s", resp.StatusCode, readGrafanaErrorBody(resp.Body))
	}

	var result AnnotationResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes)).Decode(&result); err != nil {
		return nil, fmt.Errorf("grafana: decode response: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return &result, nil
}

// ListAnnotations retrieves annotations from Grafana via GET /api/annotations.
func (c *Client) ListAnnotations(ctx context.Context, query AnnotationQuery) ([]Annotation, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+"/api/annotations", http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("grafana: create request: %w", err)
	}
	c.setAuth(req)

	q := req.URL.Query()
	if query.From > 0 {
		q.Set("from", strconv.FormatInt(query.From, 10))
	}
	if query.To > 0 {
		q.Set("to", strconv.FormatInt(query.To, 10))
	}
	if query.DashboardUID != "" {
		q.Set("dashboardUID", query.DashboardUID)
	}
	if query.Limit > 0 {
		q.Set("limit", strconv.Itoa(query.Limit))
	}
	for _, tag := range query.Tags {
		q.Add("tags", tag)
	}
	req.URL.RawQuery = q.Encode()

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("grafana: list annotations: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("grafana: list annotations returned status %d: %s", resp.StatusCode, readGrafanaErrorBody(resp.Body))
	}

	var annotations []Annotation
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBodyBytes)).Decode(&annotations); err != nil {
		return nil, fmt.Errorf("grafana: decode response: %w", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return annotations, nil
}

// DeleteAnnotation deletes an annotation by ID via DELETE /api/annotations/:id.
func (c *Client) DeleteAnnotation(ctx context.Context, id int64) error {
	url := fmt.Sprintf("%s/api/annotations/%d", c.cfg.BaseURL, id)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, http.NoBody)
	if err != nil {
		return fmt.Errorf("grafana: create request: %w", err)
	}
	c.setAuth(req)

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("grafana: delete annotation: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("grafana: delete annotation returned status %d: %s", resp.StatusCode, readGrafanaErrorBody(resp.Body))
	}
	return nil
}

func readGrafanaErrorBody(body io.Reader) string {
	errBody, readErr := io.ReadAll(io.LimitReader(body, 512))
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 64<<10))
	if readErr != nil && len(errBody) == 0 {
		return fmt.Sprintf("(failed to read error body: %v)", readErr)
	}
	return string(errBody)
}

// setAuth applies authentication headers to the request based on the client config.
func (c *Client) setAuth(req *http.Request) {
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
		return
	}
	if c.cfg.BasicAuth != nil {
		req.SetBasicAuth(c.cfg.BasicAuth.Username, c.cfg.BasicAuth.Password)
	}
}
