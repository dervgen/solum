package grafana

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewDefaults(t *testing.T) {
	c := New(Config{})
	if c.cfg.BaseURL != "http://localhost:3000" {
		t.Fatalf("expected default base URL, got %q", c.cfg.BaseURL)
	}
}

func TestNewStripsTrailingSlash(t *testing.T) {
	c := New(Config{BaseURL: "http://example.com/"})
	if strings.HasSuffix(c.cfg.BaseURL, "/") {
		t.Fatalf("expected trailing slash stripped, got %q", c.cfg.BaseURL)
	}
	if c.cfg.BaseURL != "http://example.com" {
		t.Fatalf("expected 'http://example.com', got %q", c.cfg.BaseURL)
	}
}

func TestCreateAnnotation(t *testing.T) {
	var receivedBody Annotation
	var receivedAuth string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if r.URL.Path != "/api/annotations" {
			t.Errorf("expected /api/annotations, got %s", r.URL.Path)
		}
		receivedAuth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &receivedBody)

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(AnnotationResponse{ID: 42, Message: "Annotation added"})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, APIKey: "test-key"})
	resp, err := c.CreateAnnotation(context.Background(), Annotation{
		Time: 1000,
		Text: "deploy v1.2.3",
		Tags: []string{"deploy"},
	})
	if err != nil {
		t.Fatalf("CreateAnnotation failed: %v", err)
	}

	if resp.ID != 42 {
		t.Fatalf("expected ID 42, got %d", resp.ID)
	}
	if resp.Message != "Annotation added" {
		t.Fatalf("expected message 'Annotation added', got %q", resp.Message)
	}
	if receivedBody.Text != "deploy v1.2.3" {
		t.Fatalf("expected text 'deploy v1.2.3', got %q", receivedBody.Text)
	}
	if receivedAuth != "Bearer test-key" {
		t.Fatalf("expected Bearer auth, got %q", receivedAuth)
	}
}

func TestListAnnotations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}

		q := r.URL.Query()
		if q.Get("from") != "1000" {
			t.Errorf("expected from=1000, got %q", q.Get("from"))
		}
		if q.Get("to") != "2000" {
			t.Errorf("expected to=2000, got %q", q.Get("to"))
		}
		if q.Get("limit") != "10" {
			t.Errorf("expected limit=10, got %q", q.Get("limit"))
		}
		if q.Get("dashboardUID") != "abc123" {
			t.Errorf("expected dashboardUID=abc123, got %q", q.Get("dashboardUID"))
		}
		tags := q["tags"]
		if len(tags) != 2 || tags[0] != "deploy" || tags[1] != "prod" {
			t.Errorf("expected tags [deploy, prod], got %v", tags)
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode([]Annotation{
			{ID: 1, Text: "annotation-1"},
			{ID: 2, Text: "annotation-2"},
		})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL})
	annotations, err := c.ListAnnotations(context.Background(), AnnotationQuery{
		From:         1000,
		To:           2000,
		Tags:         []string{"deploy", "prod"},
		DashboardUID: "abc123",
		Limit:        10,
	})
	if err != nil {
		t.Fatalf("ListAnnotations failed: %v", err)
	}

	if len(annotations) != 2 {
		t.Fatalf("expected 2 annotations, got %d", len(annotations))
	}
	if annotations[0].Text != "annotation-1" {
		t.Fatalf("expected 'annotation-1', got %q", annotations[0].Text)
	}
}

func TestDeleteAnnotation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("expected DELETE, got %s", r.Method)
		}
		if r.URL.Path != "/api/annotations/42" {
			t.Errorf("expected /api/annotations/42, got %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL})
	if err := c.DeleteAnnotation(context.Background(), 42); err != nil {
		t.Fatalf("DeleteAnnotation failed: %v", err)
	}
}

func TestAuthAPIKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer my-api-key" {
			t.Errorf("expected 'Bearer my-api-key', got %q", auth)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(AnnotationResponse{ID: 1})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, APIKey: "my-api-key"})
	_, _ = c.CreateAnnotation(context.Background(), Annotation{Text: "test"})
}

func TestAuthBasic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok {
			t.Error("expected basic auth")
		}
		if user != "admin" || pass != "secret" {
			t.Errorf("expected admin:secret, got %s:%s", user, pass)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(AnnotationResponse{ID: 1})
	}))
	defer srv.Close()

	c := New(Config{
		BaseURL: srv.URL,
		BasicAuth: &BasicAuthConfig{
			Username: "admin",
			Password: "secret",
		},
	})
	_, _ = c.CreateAnnotation(context.Background(), Annotation{Text: "test"})
}

func TestAuthNone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Authorization"); auth != "" {
			t.Errorf("expected no Authorization header, got %q", auth)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(AnnotationResponse{ID: 1})
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL})
	_, _ = c.CreateAnnotation(context.Background(), Annotation{Text: "test"})
}

func TestCreateAnnotationServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"message":"internal error"}`))
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL})
	_, err := c.CreateAnnotation(context.Background(), Annotation{Text: "test"})
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected error to contain status 500, got: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "internal error") {
		t.Fatalf("expected error body in message, got: %s", err.Error())
	}
}

func TestListAnnotationsServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"access denied"}`))
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL})
	_, err := c.ListAnnotations(context.Background(), AnnotationQuery{})
	if err == nil {
		t.Fatal("expected error for 403 response")
	}
	if !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected error to contain status 403, got: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "access denied") {
		t.Fatalf("expected error body in message, got: %s", err.Error())
	}
}

func TestListAnnotationsOversizedResponseBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `[{"text":"`)
		_, _ = io.WriteString(w, strings.Repeat("a", maxResponseBodyBytes+1024))
		_, _ = io.WriteString(w, `"}]`)
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL})
	if _, err := c.ListAnnotations(context.Background(), AnnotationQuery{}); err == nil {
		t.Fatal("expected truncated JSON decode error when response exceeds maxResponseBodyBytes")
	}
}
