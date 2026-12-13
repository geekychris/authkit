package authkit

import (
	"context"
	"time"
)

// DefaultCacheTTL is how long an introspection result is trusted before a
// service calls cloud-stack again. It bounds how quickly a revoked token
// stops working everywhere.
const DefaultCacheTTL = 60 * time.Second

// Authenticator ties a Client to a Cache so a service's own auth middleware
// can resolve a bearer token to an Identity in one call, after its legacy
// static-token check has already failed.
type Authenticator struct {
	Client *Client
	Cache  *Cache
}

// NewAuthenticator returns an Authenticator that introspects against
// baseURL as serviceToken, caching results for ttl (DefaultCacheTTL when
// ttl is 0).
func NewAuthenticator(baseURL, serviceToken string, ttl time.Duration) *Authenticator {
	if ttl <= 0 {
		ttl = DefaultCacheTTL
	}
	return &Authenticator{Client: NewClient(baseURL, serviceToken), Cache: NewCache(ttl)}
}

// Authenticate resolves token to an Identity, serving a cached answer when
// one is fresh enough. The returned Identity may have Active == false; that
// is not an error, it means the token is not (or no longer) valid.
func (a *Authenticator) Authenticate(ctx context.Context, token string) (*Identity, error) {
	return a.Cache.Get(ctx, token, a.Client.Introspect)
}
