package authkit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIntrospect_SendsAuthAndBody(t *testing.T) {
	var gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		var body struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotBody = body.Token
		_ = json.NewEncoder(w).Encode(Identity{Active: true, ActorID: "act_root", Kind: "personal"})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "svc-token")
	id, err := c.Introspect(t.Context(), "presented-token")
	if err != nil {
		t.Fatalf("Introspect: %v", err)
	}
	if gotAuth != "Bearer svc-token" {
		t.Errorf("Authorization header = %q, want %q", gotAuth, "Bearer svc-token")
	}
	if gotBody != "presented-token" {
		t.Errorf("body token = %q, want %q", gotBody, "presented-token")
	}
	if !id.Active || id.ActorID != "act_root" || id.Kind != "personal" {
		t.Errorf("identity = %+v", id)
	}
}

func TestIntrospect_Inactive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Identity{Active: false})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "svc-token")
	id, err := c.Introspect(t.Context(), "revoked")
	if err != nil {
		t.Fatalf("Introspect: %v", err)
	}
	if id.Active {
		t.Errorf("expected inactive, got %+v", id)
	}
}

func TestIntrospect_ErrorNeverContainsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "svc-token")
	_, err := c.Introspect(t.Context(), "super-secret-raw-token")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "super-secret-raw-token") {
		t.Errorf("error leaked raw token: %v", err)
	}
}

func TestIntrospect_ExpiresAt(t *testing.T) {
	exp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Identity{Active: true, ActorID: "act_root", ExpiresAt: &exp})
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "svc-token")
	id, err := c.Introspect(t.Context(), "tok")
	if err != nil {
		t.Fatalf("Introspect: %v", err)
	}
	if id.ExpiresAt == nil || !id.ExpiresAt.Equal(exp) {
		t.Errorf("ExpiresAt = %v, want %v", id.ExpiresAt, exp)
	}
}

// CS-582: cloud-stack answers {active:false} for narrow-scope tokens (the
// edge probe's); the middleware path must treat that as unauthenticated.
func TestAuthenticate_InactiveIsRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"active":false}`))
	}))
	defer srv.Close()
	id, err := NewAuthenticator(srv.URL, "svc-token", 0).Authenticate(t.Context(), "probe-scope-token")
	if err != nil {
		t.Fatal(err)
	}
	if id == nil || id.Active || id.ActorID != "" {
		t.Errorf("identity = %+v, want inactive with no actor", id)
	}
}
