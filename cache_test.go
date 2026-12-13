package authkit

import (
	"context"
	"testing"
	"time"
)

func TestCache_HitWithinTTL(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := NewCache(60 * time.Second)
	c.now = func() time.Time { return now }

	calls := 0
	fetch := func(ctx context.Context, token string) (*Identity, error) {
		calls++
		return &Identity{Active: true, ActorID: "act_root"}, nil
	}

	if _, err := c.Get(t.Context(), "tok", fetch); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	if _, err := c.Get(t.Context(), "tok", fetch); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("fetch called %d times, want 1 (second Get should hit cache)", calls)
	}
}

func TestCache_MissAfterTTL(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := NewCache(60 * time.Second)
	c.now = func() time.Time { return now }

	calls := 0
	fetch := func(ctx context.Context, token string) (*Identity, error) {
		calls++
		return &Identity{Active: true, ActorID: "act_root"}, nil
	}

	if _, err := c.Get(t.Context(), "tok", fetch); err != nil {
		t.Fatal(err)
	}
	now = now.Add(61 * time.Second)
	if _, err := c.Get(t.Context(), "tok", fetch); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("fetch called %d times, want 2 (TTL should have expired)", calls)
	}
}

func TestCache_KeyIsHashNotRawToken(t *testing.T) {
	c := NewCache(time.Minute)
	c.now = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }

	fetch := func(ctx context.Context, token string) (*Identity, error) {
		return &Identity{Active: true}, nil
	}
	if _, err := c.Get(t.Context(), "raw-token-value", fetch); err != nil {
		t.Fatal(err)
	}
	for key := range c.entries {
		if key == "raw-token-value" {
			t.Fatalf("cache key is the raw token, not a hash")
		}
		if len(key) != 64 { // hex-encoded sha256
			t.Fatalf("cache key %q does not look like a sha256 hex digest", key)
		}
	}
}
