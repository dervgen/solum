package httpc

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"strings"
)

// SSEEvent represents a single parsed Server-Sent Event frame.
type SSEEvent struct {
	Event string
	ID    string
	Data  string
}

// ReadSSE opens an SSE stream at path and reads up to maxEvents events until
// EOF, maxEvents is reached, or ctx expires.
func (c *Client) ReadSSE(ctx context.Context, path string, maxEvents int, extraHeaders map[string]string) ([]SSEEvent, error) {
	target := path
	if !strings.HasPrefix(path, "http://") && !strings.HasPrefix(path, "https://") {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		target = c.baseURL + path
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("httpc.ReadSSE build request: %w", err)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if c.bearerToken != "" && req.Header.Get(headerAuthorization) == "" {
		req.Header.Set(headerAuthorization, "Bearer "+c.bearerToken)
	}
	req.Header.Set("Accept", "text/event-stream")
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	// Copy client without global Timeout so ctx controls stream lifetime.
	streamClient := *c.hc
	streamClient.Timeout = 0
	resp, err := streamClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("httpc.ReadSSE %s: %w", target, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("httpc.ReadSSE %s returned HTTP %d", target, resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var (
		events []SSEEvent
		cur    SSEEvent
		lines  []string
	)
	flush := func() bool {
		if len(lines) == 0 && cur.Event == "" && cur.ID == "" {
			return false
		}
		cur.Data = strings.Join(lines, "\n")
		events = append(events, cur)
		cur = SSEEvent{}
		lines = nil
		return maxEvents > 0 && len(events) >= maxEvents
	}

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			if flush() {
				return events, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "event:"):
			cur.Event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "id:"):
			cur.ID = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
		case strings.HasPrefix(line, "data:"):
			lines = append(lines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	_ = flush()
	if err := scanner.Err(); err != nil && ctx.Err() == nil {
		return events, fmt.Errorf("httpc.ReadSSE scan: %w", err)
	}
	return events, nil
}
