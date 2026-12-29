package stdio_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/dervgen/solum/mcp"
	"github.com/dervgen/solum/mcp/stdio"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

type rawEnvelope struct {
	Error   *mcp.RPCError   `json:"error"`
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
}

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) {
	return 0, e.err
}

type errWriter struct {
	err error
}

func (e errWriter) Write([]byte) (int, error) {
	return 0, e.err
}

func parseLines(data []byte) ([]rawEnvelope, error) {
	var out []rawEnvelope
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var env rawEnvelope
		if err := json.Unmarshal(line, &env); err != nil {
			return nil, err
		}
		out = append(out, env)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeLines(t *testing.T, data []byte) []rawEnvelope {
	t.Helper()
	out, err := parseLines(data)
	if err != nil {
		t.Fatalf("decode response lines: %v", err)
	}
	return out
}

func TestNewServer_Validation(t *testing.T) {
	t.Parallel()

	if _, err := stdio.NewServer(stdio.Config{}); !errors.Is(err, stdio.ErrNilDispatcher) {
		t.Fatalf("NewServer(nil dispatcher) err = %v, want ErrNilDispatcher", err)
	}

	srv, err := stdio.NewServer(stdio.Config{
		Dispatcher: mcp.DispatcherFunc(func(_ context.Context, _ mcp.CallContext, _ mcp.RPCRequest) (any, *mcp.RPCError) {
			return nil, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	if err := srv.Serve(context.Background(), nil, &bytes.Buffer{}); !errors.Is(err, stdio.ErrNilIO) {
		t.Fatalf("Serve(nil reader) err = %v, want ErrNilIO", err)
	}
	if err := srv.Serve(context.Background(), strings.NewReader(""), nil); !errors.Is(err, stdio.ErrNilIO) {
		t.Fatalf("Serve(nil writer) err = %v, want ErrNilIO", err)
	}
}

func TestServer_LifecycleAndDispatch(t *testing.T) {
	t.Parallel()

	var dispatched []string
	var lastCall mcp.CallContext

	srv, err := stdio.NewServer(stdio.Config{
		Dispatcher: mcp.DispatcherFunc(func(_ context.Context, call mcp.CallContext, req mcp.RPCRequest) (any, *mcp.RPCError) {
			dispatched = append(dispatched, req.Method)
			lastCall = call
			switch req.Method {
			case "tools/list":
				return map[string]any{"tools": []mcp.Tool{{Name: "echo"}}}, nil
			case "tools/call":
				return mcp.ToolResult{
					Content: []mcp.ContentBlock{{Type: "text", Text: "ok"}},
				}, nil
			case "resources/list":
				return map[string]any{"resources": []any{}}, nil
			case "prompts/list":
				return nil, nil
			default:
				return nil, &mcp.RPCError{Code: -32601, Message: "method not found"}
			}
		}),
		ServerName:    "test-stdio",
		ServerVersion: "1.2.3",
		Principal: mcp.Principal{
			Subject:  "user-42",
			ClientID: "cli-1",
			Scopes:   []string{"mcp:tools:read", "mcp:tools:write"},
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"req-tools","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"echo","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":6,"method":"prompts/list"}`,
		`{"jsonrpc":"2.0","id":7,"method":"unknown/method"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	resps := decodeLines(t, out.Bytes())
	// 8 input lines minus 1 notification = 7 responses.
	if len(resps) != 7 {
		t.Fatalf("got %d responses, want 7; raw=%s", len(resps), out.String())
	}

	// 1. initialize
	var initRes struct {
		Capabilities struct {
			Tools map[string]any `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(resps[0].Result, &initRes); err != nil {
		t.Fatalf("decode initialize result: %v", err)
	}
	if initRes.ProtocolVersion != stdio.DefaultProtocolVersion {
		t.Fatalf("protocolVersion = %q, want %q", initRes.ProtocolVersion, stdio.DefaultProtocolVersion)
	}
	if initRes.Capabilities.Tools == nil {
		t.Fatalf("expected non-nil capabilities.tools object, got raw=%s", string(resps[0].Result))
	}
	if initRes.ServerInfo.Name != "test-stdio" || initRes.ServerInfo.Version != "1.2.3" {
		t.Fatalf("serverInfo = %+v, want test-stdio/1.2.3", initRes.ServerInfo)
	}

	// 2. ping must return explicit empty object "{}" (not omitted).
	if string(resps[1].ID) != "2" || string(resps[1].Result) != "{}" || resps[1].Error != nil {
		t.Fatalf("ping resp = %+v, want id=2 result={}", resps[1])
	}

	// 3. tools/list with string ID.
	if string(resps[2].ID) != `"req-tools"` || resps[2].Error != nil {
		t.Fatalf("tools/list resp = %+v", resps[2])
	}

	// 4. tools/call with large 64-bit integer ID preserved exactly.
	if string(resps[3].ID) != "9007199254740993" || resps[3].Error != nil {
		t.Fatalf("tools/call resp id=%s err=%+v", string(resps[3].ID), resps[3].Error)
	}

	// 5. resources/list.
	if string(resps[4].ID) != "5" || resps[4].Error != nil {
		t.Fatalf("resources/list resp = %+v", resps[4])
	}

	// 6. prompts/list returning (nil, nil) still emits explicit "{}" result.
	if string(resps[5].ID) != "6" || string(resps[5].Result) != "{}" || resps[5].Error != nil {
		t.Fatalf("prompts/list resp = %+v, want result={}", resps[5])
	}

	// 7. unknown/method propagates dispatcher RPCError.
	if string(resps[6].ID) != "7" || resps[6].Error == nil || resps[6].Error.Code != -32601 {
		t.Fatalf("unknown/method resp = %+v, want -32601", resps[6])
	}

	if len(dispatched) != 5 {
		t.Fatalf("dispatched methods = %v, want 5 calls", dispatched)
	}
	if lastCall.Principal.Subject != "user-42" || lastCall.Session.ProtocolVersion != stdio.DefaultProtocolVersion || lastCall.ActiveSessionID != "stdio" {
		t.Fatalf("unexpected CallContext: %+v", lastCall)
	}
}

func TestServer_NotificationsNeverRespond(t *testing.T) {
	t.Parallel()

	var seenCustomNotif bool
	srv, err := stdio.NewServer(stdio.Config{
		Dispatcher: mcp.DispatcherFunc(func(_ context.Context, _ mcp.CallContext, req mcp.RPCRequest) (any, *mcp.RPCError) {
			if req.Method == "notifications/progress" {
				seenCustomNotif = true
			}
			return map[string]any{"shouldNotBeWritten": true}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}`,
		`{"jsonrpc":"2.0","method":"ping"}`,
		`{"jsonrpc":"2.0","id":null,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":99,"method":"ping"}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	if !seenCustomNotif {
		t.Fatal("expected custom notification to be delivered to dispatcher")
	}
	resps := decodeLines(t, out.Bytes())
	if len(resps) != 1 || string(resps[0].ID) != "99" {
		t.Fatalf("expected only id=99 response, got %d: %s", len(resps), out.String())
	}
}

func TestServer_MalformedJSONInvalidRequestsAndCRLF(t *testing.T) {
	t.Parallel()

	srv, err := stdio.NewServer(stdio.Config{
		Dispatcher: mcp.DispatcherFunc(func(_ context.Context, _ mcp.CallContext, _ mcp.RPCRequest) (any, *mcp.RPCError) {
			return map[string]any{"ok": true}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	input := "\r\n   \n" +
		"{broken json\r\n" +
		`{"jsonrpc":"2.0","id":1,"method":"ping"} trailing` + "\n" +
		"123\n" +
		`{"jsonrpc":"1.0","id":10,"method":"ping"}` + "\n" +
		`{"jsonrpc":"2.0","id":11,"method":""}` + "\n" +
		`{"jsonrpc":"2.0","id":12,"method":"ping"}` // no trailing newline before EOF

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	resps := decodeLines(t, out.Bytes())
	if len(resps) != 6 {
		t.Fatalf("got %d responses, want 6; raw=%s", len(resps), out.String())
	}
	if resps[0].Error == nil || resps[0].Error.Code != -32700 {
		t.Fatalf("resp[0] = %+v, want -32700", resps[0])
	}
	if resps[1].Error == nil || resps[1].Error.Code != -32700 {
		t.Fatalf("resp[1] = %+v, want -32700", resps[1])
	}
	if resps[2].Error == nil || resps[2].Error.Code != -32600 {
		t.Fatalf("resp[2] = %+v, want -32600", resps[2])
	}
	if resps[3].Error == nil || resps[3].Error.Code != -32600 || string(resps[3].ID) != "10" {
		t.Fatalf("resp[3] = %+v, want -32600 id=10", resps[3])
	}
	if resps[4].Error == nil || resps[4].Error.Code != -32600 || string(resps[4].ID) != "11" {
		t.Fatalf("resp[4] = %+v, want -32600 id=11", resps[4])
	}
	if resps[5].Error != nil || string(resps[5].ID) != "12" || string(resps[5].Result) != "{}" {
		t.Fatalf("resp[5] = %+v, want id=12 result={}", resps[5])
	}
}

func TestServer_MaxMessageBytesEnforcement(t *testing.T) {
	t.Parallel()

	srv, err := stdio.NewServer(stdio.Config{
		Dispatcher: mcp.DispatcherFunc(func(_ context.Context, _ mcp.CallContext, _ mcp.RPCRequest) (any, *mcp.RPCError) {
			return map[string]any{"ok": true}, nil
		}),
		MaxMessageBytes: 128,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	oversized1 := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"blob":"` + strings.Repeat("a", 512) + `"}}`
	validPing := `{"jsonrpc":"2.0","id":2,"method":"ping"}`
	oversizedAtEOF := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"blob":"` + strings.Repeat("b", 256) + `"}}`

	input := oversized1 + "\n" + validPing + "\n" + oversizedAtEOF
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}

	resps := decodeLines(t, out.Bytes())
	if len(resps) != 3 {
		t.Fatalf("got %d responses, want 3; raw=%s", len(resps), out.String())
	}
	if resps[0].Error == nil || resps[0].Error.Code != -32600 {
		t.Fatalf("oversized1 resp = %+v, want -32600", resps[0])
	}
	if resps[1].Error != nil || string(resps[1].ID) != "2" || string(resps[1].Result) != "{}" {
		t.Fatalf("validPing resp = %+v, want id=2 result={}", resps[1])
	}
	if resps[2].Error == nil || resps[2].Error.Code != -32600 {
		t.Fatalf("oversizedAtEOF resp = %+v, want -32600", resps[2])
	}
}

func TestServer_ContextCancellationAndInteractivePipe(t *testing.T) {
	t.Parallel()

	// 1. Pre-canceled context returns immediately without dispatching.
	called := false
	srv, err := stdio.NewServer(stdio.Config{
		Dispatcher: mcp.DispatcherFunc(func(_ context.Context, _ mcp.CallContext, _ mcp.RPCRequest) (any, *mcp.RPCError) {
			called = true
			return nil, nil
		}),
		ProtocolVersion: mcp.ProtocolVersionLatest,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	err = srv.Serve(canceledCtx, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n"), &bytes.Buffer{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled Serve err = %v, want context.Canceled", err)
	}
	if called {
		t.Fatal("dispatcher should not be called on pre-canceled context")
	}

	// 2. Interactive bidirectional streaming over io.Pipe, then clean cancel mid-dispatch.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	inDispatch := make(chan struct{})
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()

	pipeSrv, err := stdio.NewServer(stdio.Config{
		Dispatcher: mcp.DispatcherFunc(func(ctx context.Context, _ mcp.CallContext, req mcp.RPCRequest) (any, *mcp.RPCError) {
			if req.Method == "tools/wait" {
				close(inDispatch)
				<-ctx.Done()
				return nil, nil
			}
			return map[string]any{"method": req.Method}, nil
		}),
		ProtocolVersion: mcp.ProtocolVersionLatest,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- pipeSrv.Serve(srvCtx, inR, outW)
		_ = outW.Close()
	}()

	reader := bufio.NewReader(outR)

	// Send initialize and read custom protocolVersion response.
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`+"\n"); err != nil {
		t.Fatalf("write initialize: %v", err)
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read initialize response: %v", err)
	}
	if !strings.Contains(line, mcp.ProtocolVersionLatest) {
		t.Fatalf("expected protocolVersion %s in %q", mcp.ProtocolVersionLatest, line)
	}

	// Send tools/wait which blocks until ctx cancellation.
	if _, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/wait"}`+"\n"); err != nil {
		t.Fatalf("write tools/wait: %v", err)
	}
	<-inDispatch
	srvCancel()
	_ = inW.Close()

	serveErr := <-serveDone
	_ = outR.Close()
	if !errors.Is(serveErr, context.Canceled) {
		t.Fatalf("mid-dispatch cancel err = %v, want context.Canceled", serveErr)
	}
}

func TestServer_ConcurrentServeRace(t *testing.T) {
	t.Parallel()

	srv, err := stdio.NewServer(stdio.Config{
		Dispatcher: mcp.DispatcherFunc(func(_ context.Context, call mcp.CallContext, req mcp.RPCRequest) (any, *mcp.RPCError) {
			// Mutate slices on the delivered Principal copy to confirm isolation.
			if len(call.Principal.Scopes) > 0 {
				call.Principal.Scopes[0] = "mutated"
			}
			return map[string]any{"method": req.Method, "sub": call.Principal.Subject}, nil
		}),
		Principal: mcp.Principal{
			Subject: "concurrent-user",
			Scopes:  []string{"mcp:tools:read"},
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in := strings.Join([]string{
				`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
				`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
				`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
				`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
			}, "\n") + "\n"
			var out bytes.Buffer
			if serveErr := srv.Serve(context.Background(), strings.NewReader(in), &out); serveErr != nil {
				errs <- serveErr
				return
			}
			resps, parseErr := parseLines(out.Bytes())
			if parseErr != nil {
				errs <- parseErr
				return
			}
			if len(resps) != 3 {
				errs <- errors.New("unexpected response count")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for serveErr := range errs {
		t.Fatalf("concurrent Serve error: %v", serveErr)
	}
}

func TestServer_IOErrorsAndMarshalFallback(t *testing.T) {
	t.Parallel()

	readBoom := errors.New("read failed")
	writeBoom := errors.New("write failed")

	srv, err := stdio.NewServer(stdio.Config{
		Dispatcher: mcp.DispatcherFunc(func(_ context.Context, _ mcp.CallContext, _ mcp.RPCRequest) (any, *mcp.RPCError) {
			return func() {}, nil // unmarshalable to exercise -32603 fallback
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	if err := srv.Serve(context.Background(), errReader{err: readBoom}, &bytes.Buffer{}); !errors.Is(err, readBoom) {
		t.Fatalf("Serve(errReader) err = %v, want %v", err, readBoom)
	}

	if err := srv.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), errWriter{err: writeBoom}); !errors.Is(err, writeBoom) {
		t.Fatalf("Serve(errWriter) err = %v, want %v", err, writeBoom)
	}

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":5,"method":"tools/bad"}`+"\n"), &out); err != nil {
		t.Fatalf("Serve(marshal fallback): %v", err)
	}
	resps := decodeLines(t, out.Bytes())
	if len(resps) != 1 || resps[0].Error == nil || resps[0].Error.Code != -32603 || string(resps[0].ID) != "5" {
		t.Fatalf("marshal fallback resp = %+v, want -32603 id=5", resps)
	}
}
