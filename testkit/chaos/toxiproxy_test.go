package chaos_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/dervgen/solum/testkit/chaos"
)

func TestToxiproxyClientLifecycleAndCleanup(t *testing.T) {
	t.Parallel()
	var (
		mu      sync.Mutex
		proxies = map[string]bool{}
		toxics  = map[string]bool{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/version":
			_, _ = w.Write([]byte(`{"version":"2.11.0"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/proxies":
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			proxies[body.Name] = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/toxics"):
			var body struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			toxics[body.Name] = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/proxies/"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/toxics/"):
			parts := strings.Split(r.URL.Path, "/toxics/")
			delete(toxics, parts[1])
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/proxies/"):
			name := strings.TrimPrefix(r.URL.Path, "/proxies/")
			delete(proxies, name)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tc := chaos.NewToxiproxyClient(srv.URL)
	if err := tc.Healthy(context.Background()); err != nil {
		t.Fatalf("Healthy: %v", err)
	}

	t.Run("scoped-proxy", func(t *testing.T) {
		p := tc.CreateProxy(t, "pg_proxy", "127.0.0.1:15432", "127.0.0.1:5432")
		rm := p.AddLatency(t, "lat_500", 500, 50)
		p.WithOutage(t, func() {
			if p.Listen() != "127.0.0.1:15432" {
				t.Fatalf("unexpected listen addr")
			}
		})
		rm()
	})

	mu.Lock()
	defer mu.Unlock()
	if len(proxies) != 0 || len(toxics) != 0 {
		t.Fatalf("expected cleanup to remove proxies & toxics, remaining proxies=%v toxics=%v", proxies, toxics)
	}
}
