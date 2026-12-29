// Package stdio provides a pure-stdlib newline-delimited JSON-RPC 2.0 stdio
// transport for MCP servers backed by a github.com/dervgen/solum/mcp.Dispatcher.
package stdio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/dervgen/solum/mcp"
)

const (
	// DefaultProtocolVersion is the default MCP protocol version advertised by Server.
	DefaultProtocolVersion = mcp.ProtocolVersion20250326
	// DefaultMaxMessageBytes caps a single newline-delimited JSON-RPC message at 4 MiB.
	DefaultMaxMessageBytes = 4 << 20

	defaultServerName    = "solum-mcp-stdio"
	defaultServerVersion = "dev"
	defaultReadBufSize   = 64 << 10
	jsonRPCVersion       = "2.0"

	errCodeParseError     = -32700
	errCodeInvalidRequest = -32600
	errCodeInternalError  = -32603

	methodInitialize               = "initialize"
	methodNotificationsInitialized = "notifications/initialized"
	methodPing                     = "ping"
)

var (
	// ErrNilDispatcher indicates NewServer was called without a Dispatcher.
	ErrNilDispatcher = errors.New("stdio: dispatcher is required")
	// ErrNilIO indicates Serve was called with a nil reader or writer.
	ErrNilIO = errors.New("stdio: reader and writer are required")
)

// Config configures a newline-delimited JSON-RPC 2.0 stdio MCP Server.
type Config struct {
	Dispatcher      mcp.Dispatcher
	ServerName      string
	ServerVersion   string
	ProtocolVersion string
	Principal       mcp.Principal
	MaxMessageBytes int
}

// Server serves MCP requests over newline-delimited JSON-RPC 2.0 stdio streams.
type Server struct {
	dispatcher      mcp.Dispatcher
	serverName      string
	serverVersion   string
	protocolVersion string
	principal       mcp.Principal
	maxMessageBytes int
}

type initializeCapabilities struct {
	Tools map[string]any `json:"tools"`
}

type serverInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type initializeResult struct {
	Capabilities    initializeCapabilities `json:"capabilities"`
	ServerInfo      serverInfo             `json:"serverInfo"`
	ProtocolVersion string                 `json:"protocolVersion"`
}

// NewServer constructs a stdio MCP Server from cfg.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Dispatcher == nil {
		return nil, ErrNilDispatcher
	}
	serverName := strings.TrimSpace(cfg.ServerName)
	if serverName == "" {
		serverName = defaultServerName
	}
	serverVersion := strings.TrimSpace(cfg.ServerVersion)
	if serverVersion == "" {
		serverVersion = defaultServerVersion
	}
	protocolVersion := strings.TrimSpace(cfg.ProtocolVersion)
	if protocolVersion == "" {
		protocolVersion = DefaultProtocolVersion
	}
	maxMessageBytes := cfg.MaxMessageBytes
	if maxMessageBytes <= 0 {
		maxMessageBytes = DefaultMaxMessageBytes
	}
	return &Server{
		dispatcher:      cfg.Dispatcher,
		serverName:      serverName,
		serverVersion:   serverVersion,
		protocolVersion: protocolVersion,
		principal:       clonePrincipal(cfg.Principal),
		maxMessageBytes: maxMessageBytes,
	}, nil
}

// Serve reads newline-delimited JSON-RPC 2.0 requests from r, dispatches them,
// and writes compact newline-delimited JSON-RPC 2.0 responses to w until EOF
// or ctx cancellation.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	if r == nil || w == nil {
		return ErrNilIO
	}
	if ctx == nil {
		ctx = context.Background()
	}

	now := time.Now().UTC()
	session := mcp.Session{
		CreatedAt:       now,
		LastAccessedAt:  now,
		ID:              "stdio",
		TenantSub:       s.principal.Subject,
		ProtocolVersion: s.protocolVersion,
	}

	br := bufio.NewReaderSize(r, min(s.maxMessageBytes, defaultReadBufSize))
	bw := bufio.NewWriter(w)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		line, oversized, readErr := readLineBounded(ctx, br, s.maxMessageBytes)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("stdio: read message: %w", readErr)
		}

		if oversized {
			if err := writeResponse(bw, mcp.RPCResponse{
				JSONRPC: jsonRPCVersion,
				Error: &mcp.RPCError{
					Code:    errCodeInvalidRequest,
					Message: "request exceeds maximum message size",
				},
			}); err != nil {
				return err
			}
		} else if len(line) > 0 {
			if err := s.handleLine(ctx, line, &session, bw); err != nil {
				return err
			}
		}

		if errors.Is(readErr, io.EOF) {
			return nil
		}
	}
}

func (s *Server) handleLine(ctx context.Context, line []byte, session *mcp.Session, bw *bufio.Writer) error {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}

	req, decodeErr := decodeRequest(trimmed)
	if decodeErr != nil {
		return writeResponse(bw, mcp.RPCResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Error:   decodeErr,
		})
	}

	switch req.Method {
	case methodNotificationsInitialized:
		return nil

	case methodInitialize:
		if req.ID == nil {
			return nil
		}
		return writeResponse(bw, mcp.RPCResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Result: initializeResult{
				Capabilities: initializeCapabilities{
					Tools: map[string]any{},
				},
				ServerInfo: serverInfo{
					Name:    s.serverName,
					Version: s.serverVersion,
				},
				ProtocolVersion: s.protocolVersion,
			},
		})

	case methodPing:
		if req.ID == nil {
			return nil
		}
		return writeResponse(bw, mcp.RPCResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Result:  struct{}{},
		})

	default:
		session.LastAccessedAt = time.Now().UTC()
		callCtx := mcp.CallContext{
			ActiveSessionID: session.ID,
			Principal:       clonePrincipal(s.principal),
			Session:         *session,
		}
		result, rpcErr := s.dispatcher.HandleRPC(ctx, callCtx, req)
		if req.ID == nil {
			return nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if rpcErr != nil {
			return writeResponse(bw, mcp.RPCResponse{
				JSONRPC: jsonRPCVersion,
				ID:      req.ID,
				Error:   rpcErr,
			})
		}
		if result == nil {
			result = struct{}{}
		}
		return writeResponse(bw, mcp.RPCResponse{
			JSONRPC: jsonRPCVersion,
			ID:      req.ID,
			Result:  result,
		})
	}
}

func decodeRequest(line []byte) (mcp.RPCRequest, *mcp.RPCError) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()

	var req mcp.RPCRequest
	if err := dec.Decode(&req); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return mcp.RPCRequest{}, &mcp.RPCError{
				Code:    errCodeInvalidRequest,
				Message: "invalid request: malformed json-rpc envelope",
			}
		}
		return mcp.RPCRequest{}, &mcp.RPCError{
			Code:    errCodeParseError,
			Message: "parse error: malformed json",
		}
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return mcp.RPCRequest{}, &mcp.RPCError{
			Code:    errCodeParseError,
			Message: "parse error: unexpected trailing data",
		}
	}

	if req.JSONRPC != jsonRPCVersion || strings.TrimSpace(req.Method) == "" {
		return req, &mcp.RPCError{
			Code:    errCodeInvalidRequest,
			Message: "invalid request: jsonrpc 2.0 and non-empty method are required",
		}
	}
	return req, nil
}

func readLineBounded(ctx context.Context, br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	oversized := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		frag, err := br.ReadSlice('\n')
		if !oversized {
			chunk := frag
			if err == nil {
				chunk = trimTrailingLineEnd(chunk)
				if len(chunk) == 0 && len(frag) == 1 && len(buf) > 0 && buf[len(buf)-1] == '\r' {
					buf = buf[:len(buf)-1]
				}
			}
			if len(buf)+len(chunk) > maxBytes {
				oversized = true
				buf = nil
			} else if len(chunk) > 0 {
				buf = append(buf, chunk...)
			}
		}
		if err == nil {
			if !oversized {
				buf = trimTrailingCR(buf)
			}
			return buf, oversized, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			if oversized {
				return nil, true, io.EOF
			}
			buf = trimTrailingLineEnd(buf)
			return buf, false, io.EOF
		}
		return nil, false, err
	}
}

func trimTrailingLineEnd(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return trimTrailingCR(b)
}

func trimTrailingCR(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		b = b[:len(b)-1]
	}
	return b
}

func writeResponse(bw *bufio.Writer, resp mcp.RPCResponse) error {
	payload, err := json.Marshal(resp)
	if err != nil {
		fallback := mcp.RPCResponse{
			JSONRPC: jsonRPCVersion,
			ID:      resp.ID,
			Error: &mcp.RPCError{
				Code:    errCodeInternalError,
				Message: "failed to encode response",
			},
		}
		payload, err = json.Marshal(fallback)
		if err != nil {
			return fmt.Errorf("stdio: marshal fallback response: %w", err)
		}
	}
	if _, err := bw.Write(payload); err != nil {
		return fmt.Errorf("stdio: write response: %w", err)
	}
	if err := bw.WriteByte('\n'); err != nil {
		return fmt.Errorf("stdio: write newline: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return fmt.Errorf("stdio: flush response: %w", err)
	}
	return nil
}

func clonePrincipal(p mcp.Principal) mcp.Principal {
	return mcp.Principal{
		Subject:  p.Subject,
		ClientID: p.ClientID,
		Audience: slices.Clone(p.Audience),
		Scopes:   slices.Clone(p.Scopes),
	}
}
