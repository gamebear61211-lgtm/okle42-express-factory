package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestHealth(t *testing.T) {
	rec := httptest.NewRecorder()
	serve(rec, httptest.NewRequest("GET", "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", rec.Code)
	}
}

func TestUnknownRouteIsErrorEnvelope(t *testing.T) {
	for _, target := range []string{"/", "/nope", "//health", "/health/"} {
		rec := httptest.NewRecorder()
		serve(rec, httptest.NewRequest("GET", target, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", target, rec.Code)
		}
		var body errorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Errorf("%s: %v", target, err)
		}
		if body.Error.Code != "not_found" || body.Error.Message == "" {
			t.Errorf("%s: body %s", target, rec.Body)
		}
	}
}

func TestJournalKeepsContentsWhenReopened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	for _, line := range []string{"a\n", "b\n"} {
		f, err := openJournal(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(line); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "a\nb\n" {
		t.Fatalf("journal %q, %v", got, err)
	}
}
