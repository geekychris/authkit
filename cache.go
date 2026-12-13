package authkit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

// Cache remembers introspection results for a short time so a service does
// not call cloud-stack on every request a token makes. Entries are kept
// only in memory and are keyed by the token's hash, never the raw token.
type Cache struct {
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	entries map[string]cacheEntry
}

type cacheEntry struct {
	identity Identity
	expires  time.Time
}

// NewCache returns a Cache that forgets an entry ttl after it was stored.
func NewCache(ttl time.Duration) *Cache {
	return &Cache{ttl: ttl, now: time.Now, entries: map[string]cacheEntry{}}
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Get returns the cached Identity for token if still fresh, else calls fetch
// and caches its result (errors are not cached).
func (c *Cache) Get(ctx context.Context, token string, fetch func(context.Context, string) (*Identity, error)) (*Identity, error) {
	key := hashToken(token)
	now := c.now()

	c.mu.Lock()
	if e, ok := c.entries[key]; ok && now.Before(e.expires) {
		c.mu.Unlock()
		id := e.identity
		return &id, nil
	}
	c.mu.Unlock()

	id, err := fetch(ctx, token)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.entries[key] = cacheEntry{identity: *id, expires: c.now().Add(c.ttl)}
	c.mu.Unlock()
	return id, nil
}
