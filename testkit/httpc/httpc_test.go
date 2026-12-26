package httpc_test

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/solum/testkit/httpc"
)

func TestClientDoJSONAndTraceparent(t *testing.T) {
	t.Parallel()
	var gotAuth, gotTP string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotTP = r.Header.Get("traceparent")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"ok": "yes"})
	}))
	defer srv.Close()

	c := httpc.New(srv.URL, httpc.WithBearer("tok-123"))
	resp := c.MustDoJSON(context.Background(), t, http.MethodPost, "/items", map[string]string{"a": "b"}, nil)
	var out map[string]string
	resp.RequireJSON(t, http.StatusCreated, &out)
	if out["ok"] != "yes" {
		t.Fatalf("unexpected response: %+v", out)
	}
	if gotAuth != "Bearer tok-123" {
		t.Fatalf("unexpected auth header: %q", gotAuth)
	}
	if !strings.HasPrefix(gotTP, "00-") {
		t.Fatalf("expected W3C traceparent, got %q", gotTP)
	}
}

func TestReadSSE(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "event: progress\nid: 1\ndata: {\"pct\":50}\n\nevent: done\nid: 2\ndata: {\"pct\":100}\n\n")
	}))
	defer srv.Close()

	c := httpc.New(srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	events, err := c.ReadSSE(ctx, "/events", 2, nil)
	if err != nil {
		t.Fatalf("ReadSSE: %v", err)
	}
	if len(events) != 2 || events[0].Event != "progress" || events[1].ID != "2" {
		t.Fatalf("unexpected SSE events: %+v", events)
	}
}

func TestDialWSHandshakeAndEcho(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Sec-WebSocket-Key")
		sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])

		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: test.v1\r\n\r\n", accept)
		_ = rw.Flush()

		// Read one small masked text frame from client and echo unmasked.
		br := bufio.NewReader(conn)
		var hdr [2]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		n := int(hdr[1] & 0x7F)
		var mask [4]byte
		_, _ = io.ReadFull(br, mask[:])
		payload := make([]byte, n)
		_, _ = io.ReadFull(br, payload)
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
		_, _ = conn.Write(append([]byte{0x81, byte(len(payload))}, payload...))
	}))
	defer srv.Close()

	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/ws"
	ws, err := httpc.DialWS(context.Background(), wsURL, httpc.WSOptions{
		Subprotocols: []string{"test.v1"},
	})
	if err != nil {
		t.Fatalf("DialWS: %v", err)
	}
	defer ws.Close()
	if ws.Protocol != "test.v1" {
		t.Fatalf("expected protocol test.v1, got %q", ws.Protocol)
	}
	if err := ws.WriteJSON(map[string]string{"hello": "world"}); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var echo map[string]string
	if err := ws.ReadJSON(2*time.Second, &echo); err != nil {
		t.Fatalf("ReadJSON: %v", err)
	}
	if echo["hello"] != "world" {
		t.Fatalf("unexpected echo: %+v", echo)
	}
}
