// Package authkit lets a Go service accept cloud-stack-issued bearer tokens
// without copying HTTP plumbing: Client calls cloud-stack's
// POST /v1/auth:introspect, Cache remembers the answer for a short time, and
// Authenticate ties the two together for a service's own auth middleware to
// call after its legacy static-token check fails.
//
// It has no dependencies beyond the standard library: tickets and faas are
// separate Go modules that cannot import cloud-stack's internal packages,
// and pulling in cloud-stack's full dependency tree for this would be a lot
// for a 200-line helper.
package authkit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Identity is the shape POST /v1/auth:introspect answers with. Active is the
// only field set when Active is false.
type Identity struct {
	Active      bool       `json:"active"`
	ActorID     string     `json:"actorId,omitempty"`
	DisplayName string     `json:"displayName,omitempty"`
	Kind        string     `json:"kind,omitempty"`
	Scopes      []string   `json:"scopes,omitempty"`
	ExpiresAt   *time.Time `json:"expiresAt,omitempty"`
}

// Client calls cloud-stack's introspection endpoint, authenticating itself
// with its own service token.
type Client struct {
	// BaseURL is cloud-stack's API base, e.g. "http://cloud-stack-api:8080".
	BaseURL string
	// ServiceToken is this service's own cloud-stack bearer token.
	ServiceToken string
	// HTTP is the client used to call cloud-stack; defaults to
	// http.DefaultClient when nil.
	HTTP *http.Client
}

// NewClient returns a Client ready to call baseURL's introspection endpoint
// as serviceToken.
func NewClient(baseURL, serviceToken string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), ServiceToken: serviceToken}
}

// Introspect asks cloud-stack whether token is active, and if so who it
// belongs to. The returned error never contains the raw token, so it is
// safe to log.
func (c *Client) Introspect(ctx context.Context, token string) (*Identity, error) {
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	body, err := json.Marshal(struct {
		Token string `json:"token"`
	}{Token: token})
	if err != nil {
		return nil, fmt.Errorf("authkit: encode introspect request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/auth:introspect", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("authkit: build introspect request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.ServiceToken)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("authkit: introspect request failed: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, fmt.Errorf("authkit: read introspect response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("authkit: introspect returned %d", resp.StatusCode)
	}
	var id Identity
	if err := json.Unmarshal(respBody, &id); err != nil {
		return nil, fmt.Errorf("authkit: decode introspect response: %w", err)
	}
	return &id, nil
}
