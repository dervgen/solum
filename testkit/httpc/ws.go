package httpc

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6455 §4.2.2 mandates SHA-1 for Sec-WebSocket-Accept handshake.
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID        = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsOpcodeCont  = 0x0
	wsOpcodeText  = 0x1
	wsOpcodeBin   = 0x2
	wsOpcodeClose = 0x8
	wsOpcodePing  = 0x9
	wsOpcodePong  = 0xA
)

// WSOptions configures DialWS handshake parameters.
type WSOptions struct {
	Headers      http.Header
	Subprotocols []string
	Timeout      time.Duration
}

// WSUpgradeError is returned when the server rejects a WebSocket upgrade with
// a non-101 HTTP status code.
type WSUpgradeError struct {
	Header     http.Header
	StatusCode int
}

// Error implements the error interface.
func (e *WSUpgradeError) Error() string {
	return fmt.Sprintf("websocket upgrade rejected with HTTP %d", e.StatusCode)
}

// WSConn is a minimal, stdlib-only RFC 6455 WebSocket client connection for tests.
type WSConn struct {
	conn     net.Conn
	br       *bufio.Reader
	Header   http.Header
	Protocol string
	writeMu  sync.Mutex
	readMu   sync.Mutex
}

func closeCloser(c io.Closer) {
	if c != nil {
		_ = c.Close()
	}
}

// DialWS establishes an RFC 6455 WebSocket connection to rawURL (ws://, wss://, http://, or https://).
func DialWS(ctx context.Context, rawURL string, opts WSOptions) (*WSConn, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("httpc.DialWS parse url: %w", err)
	}
	useTLS := u.Scheme == "wss" || u.Scheme == "https"
	host := u.Host
	if u.Port() == "" {
		defaultPort := "80"
		if useTLS {
			defaultPort = "443"
		}
		host = net.JoinHostPort(u.Hostname(), defaultPort)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	var conn net.Conn
	if useTLS {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    &tls.Config{MinVersion: tls.VersionTLS12},
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", host)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("httpc.DialWS dial %s: %w", host, err)
	}
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(timeout)
	}
	if setErr := conn.SetDeadline(deadline); setErr != nil {
		closeCloser(conn)
		return nil, fmt.Errorf("httpc.DialWS set deadline: %w", setErr)
	}

	var keyBytes [16]byte
	if _, err := rand.Read(keyBytes[:]); err != nil {
		closeCloser(conn)
		return nil, fmt.Errorf("httpc.DialWS key: %w", err)
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\n", reqURI)
	fmt.Fprintf(&sb, "Host: %s\r\n", u.Host)
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&sb, "Sec-WebSocket-Key: %s\r\n", secKey)
	sb.WriteString("Sec-WebSocket-Version: 13\r\n")
	if len(opts.Subprotocols) > 0 {
		fmt.Fprintf(&sb, "Sec-WebSocket-Protocol: %s\r\n", strings.Join(opts.Subprotocols, ", "))
	}
	for k, vals := range opts.Headers {
		for _, v := range vals {
			fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
		}
	}
	sb.WriteString("\r\n")

	if _, err := io.WriteString(conn, sb.String()); err != nil {
		closeCloser(conn)
		return nil, fmt.Errorf("httpc.DialWS write handshake: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		closeCloser(conn)
		return nil, fmt.Errorf("httpc.DialWS read handshake: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		closeCloser(conn)
		return nil, &WSUpgradeError{StatusCode: resp.StatusCode, Header: resp.Header}
	}

	// #nosec G401 -- RFC 6455 §4.2.2 mandates SHA-1 for Sec-WebSocket-Accept verification.
	sum := sha1.Sum([]byte(secKey + wsGUID))
	wantAccept := base64.StdEncoding.EncodeToString(sum[:])
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != wantAccept {
		closeCloser(conn)
		return nil, fmt.Errorf("httpc.DialWS invalid Sec-WebSocket-Accept: got %q, want %q", got, wantAccept)
	}

	if clrErr := conn.SetDeadline(time.Time{}); clrErr != nil {
		closeCloser(conn)
		return nil, fmt.Errorf("httpc.DialWS clear deadline: %w", clrErr)
	}
	return &WSConn{
		conn:     conn,
		br:       br,
		Header:   resp.Header,
		Protocol: resp.Header.Get("Sec-WebSocket-Protocol"),
	}, nil
}

// WriteText sends a masked RFC 6455 text frame.
func (w *WSConn) WriteText(msg string) error {
	return w.writeFrame(wsOpcodeText, []byte(msg))
}

// WriteJSON marshals v as JSON and sends it as a text frame.
func (w *WSConn) WriteJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return w.writeFrame(wsOpcodeText, b)
}

func (w *WSConn) writeFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()

	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	hdr := make([]byte, 0, 14)
	hdr = append(hdr, 0x80|opcode)
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, 0x80|byte(n))
	case n < 65536:
		hdr = append(hdr, 0x80|126)
		hdr = binary.BigEndian.AppendUint16(hdr, uint16(n))
	default:
		hdr = append(hdr, 0x80|127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	hdr = append(hdr, mask[:]...)

	masked := make([]byte, n)
	for i := range n {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := w.conn.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		if _, err := w.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

// ReadText reads the next text frame (automatically responding to Ping frames)
// within timeout.
func (w *WSConn) ReadText(timeout time.Duration) (string, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()

	if timeout > 0 {
		if err := w.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			return "", err
		}
		defer func() {
			if err := w.conn.SetReadDeadline(time.Time{}); err != nil {
				// Best-effort clear read deadline on return.
				return
			}
		}()
	}

	const maxMessageBytes = 16 << 20
	var msgBuf []byte
	inFrag := false
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
			return "", err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0F
		masked := (hdr[1] & 0x80) != 0
		length := uint64(hdr[1] & 0x7F)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return "", err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return "", err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}
		if length > maxMessageBytes {
			return "", errors.New("websocket frame exceeds 16 MiB limit")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return "", err
			}
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(w.br, payload); err != nil {
			return "", err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}

		switch opcode {
		case wsOpcodeText, wsOpcodeBin:
			if inFrag {
				return "", errors.New("websocket unexpected data frame during fragmented message")
			}
			if fin {
				return string(payload), nil
			}
			inFrag = true
			if len(payload) > maxMessageBytes {
				return "", errors.New("websocket fragmented message exceeds 16 MiB limit")
			}
			msgBuf = append(msgBuf, payload...)
		case wsOpcodeCont:
			if !inFrag {
				return "", errors.New("websocket unexpected continuation frame")
			}
			if len(msgBuf)+len(payload) > maxMessageBytes {
				return "", errors.New("websocket fragmented message exceeds 16 MiB limit")
			}
			msgBuf = append(msgBuf, payload...)
			if fin {
				return string(msgBuf), nil
			}
		case wsOpcodePing:
			if err := w.writeFrame(wsOpcodePong, payload); err != nil {
				return "", err
			}
		case wsOpcodePong:
			continue
		case wsOpcodeClose:
			return "", io.EOF
		}
	}
}

// ReadJSON reads the next text frame and unmarshals it into dst.
func (w *WSConn) ReadJSON(timeout time.Duration, dst any) error {
	txt, err := w.ReadText(timeout)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(txt), dst)
}

// Close sends a best-effort Close frame and closes the underlying TCP connection.
func (w *WSConn) Close() error {
	if w == nil || w.conn == nil {
		return nil
	}
	if err := w.writeFrame(wsOpcodeClose, nil); err != nil {
		return w.conn.Close()
	}
	return w.conn.Close()
}
