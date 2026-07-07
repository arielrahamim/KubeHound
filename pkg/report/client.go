package report

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// gremlinClient talks to the JanusGraph Gremlin server over its HTTP endpoint. The
// KubeHound ingest path uses the WebSocket client, but for a read-only report the
// HTTP channelizer (same host:port) is simpler and needs no GraphSON codec deps.
type gremlinClient struct {
	endpoint string
	http     *http.Client
}

// newGremlinClient derives the HTTP endpoint from the configured JanusGraph URL,
// which is a ws:// URL (e.g. ws://localhost:8182/gremlin). The Gremlin server serves
// HTTP POST on the same host:port, so we swap the scheme and drop the /gremlin path.
func newGremlinClient(janusGraphURL string, timeout time.Duration) (*gremlinClient, error) {
	u, err := url.Parse(janusGraphURL)
	if err != nil {
		return nil, fmt.Errorf("parse janusgraph url %q: %w", janusGraphURL, err)
	}
	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	case "http", "https":
		// already http
	default:
		return nil, fmt.Errorf("unsupported janusgraph url scheme %q", u.Scheme)
	}
	if timeout == 0 {
		timeout = 60 * time.Second
	}

	return &gremlinClient{
		endpoint: fmt.Sprintf("%s://%s", u.Scheme, u.Host),
		http:     &http.Client{Timeout: timeout},
	}, nil
}

// submit runs a Gremlin query string and returns the decoded result rows.
func (c *gremlinClient) submit(ctx context.Context, query string) ([]interface{}, error) {
	payload, err := json.Marshal(map[string]string{"gremlin": query})
	if err != nil {
		return nil, fmt.Errorf("marshal gremlin payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gremlin request: %w", err)
	}
	defer resp.Body.Close()

	buf := new(bytes.Buffer)
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		return nil, fmt.Errorf("read gremlin response: %w", err)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("gremlin http %d: %s", resp.StatusCode, strings.TrimSpace(buf.String()))
	}

	return unmarshalResult(buf.Bytes())
}

// ping verifies the endpoint is reachable and serving the graph.
func (c *gremlinClient) ping(ctx context.Context) error {
	_, err := c.submit(ctx, "g.inject(1)")

	return err
}
