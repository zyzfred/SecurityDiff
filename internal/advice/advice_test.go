package advice

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"securitydiff/internal/core"
)

func TestLocalOnly(t *testing.T) {
	for _, url := range []string{"http://example.invalid/v1", "https://example.invalid", "http://localhost:8000/", "http://user@127.0.0.1", "http://127.0.0.1/x?token=abc"} {
		if _, e := endpoint(Options{Endpoint: url}); e == nil {
			t.Error(url)
		}
	}
	for _, url := range []string{"http://example.invalid", "http://127.0.0.1:1234"} {
		if _, e := endpoint(Options{Endpoint: url, Online: true}); e == nil {
			t.Error(url)
		}
	}
	if _, e := endpoint(Options{Endpoint: "https://example.invalid/v1/chat/completions", Online: true}); e != nil {
		t.Fatal(e)
	}
}
func TestMinimalRequest(t *testing.T) {
	t.Setenv("SECURITY_DIFF_MODEL_KEY", "not-sent-to-local")
	r := core.Report{Root: "private-root", Findings: []core.Finding{{ID: "private-id", Title: "test title", Path: "private-path", Evidence: []core.Evidence{{Text: "private-data"}}}}}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, e := io.ReadAll(r.Body)
		if e != nil || strings.Contains(string(body), "private-") || !strings.Contains(string(body), "test title") || r.Header.Get("Authorization") != "" {
			t.Error("unexpected metadata")
		}
		io.WriteString(w, `{"choices":[{"message":{"content":"ok\u001b"}}]}`)
	}))
	defer srv.Close()
	text, e := Ask(context.Background(), r, Options{Model: "local-test", Endpoint: srv.URL})
	if e != nil || text != "ok" || calls != 1 {
		t.Fatal(text, e, calls)
	}
}
func TestNoRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Error("redirect followed")
		}
		http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	if _, e := Ask(context.Background(), core.Report{Findings: []core.Finding{{}}}, Options{Model: "local", Endpoint: srv.URL}); e == nil {
		t.Fatal("redirect must fail")
	}
}

func TestRemoteExcludesPrivateCoordinates(t *testing.T) {
	data, e := payload(core.Report{Findings: []core.Finding{{Tool: "trivy", Rule: "privateProject-1", Detail: "privateProject-1@1.2.3", Path: "src/privateProject-1", Title: "privateProject-1", Fix: "privateProject-1"}}}, Options{Model: "demo", Online: true})
	if e != nil || strings.Contains(string(data), "privateProject") {
		t.Fatal(e)
	}
}
