package notion

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewFromEnv(t *testing.T) {
	t.Run("nil when unset", func(t *testing.T) {
		t.Setenv(EnvToken, "")
		t.Setenv(EnvDatabaseID, "")
		if NewFromEnv() != nil {
			t.Fatal("expected nil notifier when env unset")
		}
	})
	t.Run("nil when only token set", func(t *testing.T) {
		t.Setenv(EnvToken, "ntn_abc")
		t.Setenv(EnvDatabaseID, "")
		if NewFromEnv() != nil {
			t.Fatal("expected nil notifier when db id missing")
		}
	})
	t.Run("configured when both set", func(t *testing.T) {
		t.Setenv(EnvToken, "ntn_abc")
		t.Setenv(EnvDatabaseID, "https://notion.so/ws/1234567890abcdef1234567890abcdef?v=x")
		n := NewFromEnv()
		if n == nil {
			t.Fatal("expected configured notifier")
		}
		if n.databaseID != "1234567890abcdef1234567890abcdef" {
			t.Fatalf("db id not normalized from URL: %q", n.databaseID)
		}
	})
}

func TestNotify_NilReceiverIsNoop(t *testing.T) {
	var n *Notifier
	n.Notify(Event{Type: EventRegistered}) // must not panic
}

func TestNormalizeDatabaseID(t *testing.T) {
	cases := map[string]string{
		"1234567890abcdef1234567890abcdef":                                    "1234567890abcdef1234567890abcdef",
		"12345678-90ab-cdef-1234-567890abcdef":                                "1234567890abcdef1234567890abcdef",
		"https://www.notion.so/me/My-DB-12345678-90ab-cdef-1234-567890abcdef": "1234567890abcdef1234567890abcdef",
		"  1234567890abcdef1234567890abcdef  ":                                "1234567890abcdef1234567890abcdef",
		"not-an-id":                                                           "",
	}
	for in, want := range cases {
		if got := normalizeDatabaseID(in); got != want {
			t.Errorf("normalizeDatabaseID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildPage(t *testing.T) {
	n := &Notifier{databaseID: "db123"}
	when := time.Date(2026, 6, 24, 12, 0, 0, 0, time.UTC)

	page := n.buildPage(Event{Type: EventSandboxLogin, Email: "a@b.com", Business: "Acme", When: when})
	if page["parent"].(map[string]any)["database_id"] != "db123" {
		t.Fatal("parent database_id missing")
	}
	props := page["properties"].(map[string]any)
	for _, key := range []string{"Name", "Event", "Email", "Business", "When"} {
		if _, ok := props[key]; !ok {
			t.Errorf("expected property %q", key)
		}
	}
	if props["Event"].(map[string]any)["select"].(map[string]any)["name"] != EventSandboxLogin {
		t.Error("Event select name wrong")
	}
	if props["When"].(map[string]any)["date"].(map[string]any)["start"] != "2026-06-24T12:00:00Z" {
		t.Errorf("When date wrong: %v", props["When"])
	}

	// Anonymous: empty Email/Business are omitted, not written blank.
	anon := n.buildPage(Event{Type: EventSandboxTry, When: when})
	aprops := anon["properties"].(map[string]any)
	if _, ok := aprops["Email"]; ok {
		t.Error("Email should be omitted when empty")
	}
	if _, ok := aprops["Business"]; ok {
		t.Error("Business should be omitted when empty")
	}
}

func TestPost_SendsAuthAndPayload(t *testing.T) {
	var gotAuth, gotVersion, gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotVersion = r.Header.Get("Notion-Version")
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := &Notifier{token: "ntn_secret", databaseID: "db1", baseURL: srv.URL, httpClient: srv.Client()}
	if err := n.post(context.Background(), Event{Type: EventRegistered, Email: "x@y.com", Business: "Z"}); err != nil {
		t.Fatalf("post failed: %v", err)
	}
	if gotAuth != "Bearer ntn_secret" {
		t.Errorf("auth header = %q", gotAuth)
	}
	if gotVersion != apiVersion {
		t.Errorf("version header = %q", gotVersion)
	}
	if gotPath != "/v1/pages" {
		t.Errorf("path = %q", gotPath)
	}
	if gotBody["parent"] == nil {
		t.Error("body missing parent")
	}
}

func TestPost_ErrorRedactsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		// Echo the token back, as a misbehaving API might.
		_, _ = w.Write([]byte(`{"error":"bad token ntn_secret"}`))
	}))
	defer srv.Close()

	n := &Notifier{token: "ntn_secret", databaseID: "db1", baseURL: srv.URL, httpClient: srv.Client()}
	err := n.post(context.Background(), Event{Type: EventRegistered})
	if err == nil {
		t.Fatal("expected error on 400")
	}
	if strings.Contains(err.Error(), "ntn_secret") {
		t.Errorf("token leaked in error: %v", err)
	}
}
