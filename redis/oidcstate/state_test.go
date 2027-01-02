package oidcstate

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/solum/core/authcontract"
	solumredis "github.com/dervgen/solum/redis"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

// miniRESPServer is a minimal in-process RESP2 TCP server supporting PING, HELLO, CLIENT, SET, GETDEL
// so oidcstate tests run deterministically with zero external dependencies.
type miniRESPServer struct {
	ln   net.Listener
	mu   sync.Mutex
	kv   map[string]string
	wg   sync.WaitGroup
	done chan struct{}
}

func startMiniRESPServer(t *testing.T) *miniRESPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &miniRESPServer{
		ln:   ln,
		kv:   make(map[string]string),
		done: make(chan struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s
}

func (s *miniRESPServer) addr() string { return s.ln.Addr().String() }

func (s *miniRESPServer) close() {
	close(s.done)
	_ = s.ln.Close()
	s.wg.Wait()
}

func (s *miniRESPServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer func() { _ = c.Close() }()
			s.serveConn(c)
		}(conn)
	}
}

func readRESPArray(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("expected array, got %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, n)
	for range n {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hdr = strings.TrimRight(hdr, "\r\n")
		if !strings.HasPrefix(hdr, "$") {
			return nil, fmt.Errorf("expected bulk string, got %q", hdr)
		}
		sz, err := strconv.Atoi(hdr[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:sz]))
	}
	return args, nil
}

func (s *miniRESPServer) serveConn(c net.Conn) {
	r := bufio.NewReader(c)
	w := bufio.NewWriter(c)
	for {
		args, err := readRESPArray(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "PING":
			_, _ = w.WriteString("+PONG\r\n")
		case "HELLO":
			// Force RESP2 fallback by returning NOPROTO error as Redis 5/6 does for HELLO 3.
			_, _ = w.WriteString("-NOPROTO unsupported protocol version\r\n")
		case "CLIENT", "SELECT":
			_, _ = w.WriteString("+OK\r\n")
		case "SET":
			if len(args) >= 3 {
				s.mu.Lock()
				s.kv[args[1]] = args[2]
				s.mu.Unlock()
			}
			_, _ = w.WriteString("+OK\r\n")
		case "GETDEL":
			if len(args) < 2 {
				_, _ = w.WriteString("-ERR wrong number of arguments\r\n")
			} else {
				s.mu.Lock()
				val, ok := s.kv[args[1]]
				delete(s.kv, args[1])
				s.mu.Unlock()
				if !ok {
					_, _ = w.WriteString("$-1\r\n")
				} else {
					_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(val), val)
				}
			}
		default:
			_, _ = w.WriteString("+OK\r\n")
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

func TestRedisStateStore_NilAndEmptyGuards(t *testing.T) {
	ctx := context.Background()
	store := NewRedisStateStore(nil)
	if err := store.Save(ctx, "st-1", authcontract.AuthState{}, time.Minute); !errors.Is(err, authcontract.ErrInvalidState) {
		t.Fatalf("nil client Save err = %v, want ErrInvalidState", err)
	}
	if _, err := store.Consume(ctx, "st-1"); !errors.Is(err, authcontract.ErrInvalidState) {
		t.Fatalf("nil client Consume err = %v, want ErrInvalidState", err)
	}
}

func TestRedisStateStore_SaveConsumeReplayExpiredAndCorrupt(t *testing.T) {
	srv := startMiniRESPServer(t)
	defer srv.close()

	client, err := solumredis.New(solumredis.Config{Addr: srv.addr(), PoolSize: 2, MaxRetries: 1})
	if err != nil {
		t.Fatalf("solumredis.New: %v", err)
	}
	defer func() { _ = client.Close() }()

	store := NewRedisStateStore(client)
	ctx := context.Background()

	// Empty state rejected.
	if err := store.Save(ctx, "", authcontract.AuthState{}, time.Minute); !errors.Is(err, authcontract.ErrInvalidState) {
		t.Fatalf("empty state Save err = %v, want ErrInvalidState", err)
	}
	if _, err := store.Consume(ctx, ""); !errors.Is(err, authcontract.ErrInvalidState) {
		t.Fatalf("empty state Consume err = %v, want ErrInvalidState", err)
	}

	// Happy path Save + single-use Consume.
	want := authcontract.AuthState{
		Nonce:         "nonce-1",
		CodeVerifier:  "verifier-1",
		RedirectAfter: "/dashboard",
	}
	if err := store.Save(ctx, "tok-abc", want, time.Minute); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := store.Consume(ctx, "tok-abc")
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if got.Nonce != want.Nonce || got.CodeVerifier != want.CodeVerifier || got.RedirectAfter != want.RedirectAfter {
		t.Fatalf("consumed state = %+v, want %+v", got, want)
	}

	// Replay must fail closed via GETDEL.
	if _, err := store.Consume(ctx, "tok-abc"); !errors.Is(err, authcontract.ErrInvalidState) {
		t.Fatalf("replay Consume err = %v, want ErrInvalidState", err)
	}

	// Expired record must be rejected even if still in Redis.
	expired := authcontract.AuthState{
		Nonce:     "expired-nonce",
		ExpiresAt: time.Now().UTC().Add(-time.Second),
	}
	if err := store.Save(ctx, "tok-expired", expired, time.Minute); err != nil {
		t.Fatalf("Save expired: %v", err)
	}
	if _, err := store.Consume(ctx, "tok-expired"); !errors.Is(err, authcontract.ErrInvalidState) {
		t.Fatalf("expired Consume err = %v, want ErrInvalidState", err)
	}

	// Corrupt JSON must fail closed.
	srv.mu.Lock()
	srv.kv[defaultRedisStatePrefix+"tok-corrupt"] = "{not-valid-json"
	srv.mu.Unlock()
	if _, err := store.Consume(ctx, "tok-corrupt"); !errors.Is(err, authcontract.ErrInvalidState) {
		t.Fatalf("corrupt JSON Consume err = %v, want ErrInvalidState", err)
	}
}
