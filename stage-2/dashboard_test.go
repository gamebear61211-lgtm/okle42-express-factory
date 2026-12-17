package main

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestDashboardIsServedWhole(t *testing.T) {
	s := start(t)
	page := s.get("/dashboard", "")
	if page.status != 200 {
		t.Fatalf("status %d", page.status)
	}
	for _, id := range []string{"dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error", "exposures-ecosystem", "exposures"} {
		if strings.Count(page.raw, `data-testid="`+id+`"`) != 1 {
			t.Errorf("the page must have one %s", id)
		}
	}
	files := regexp.MustCompile(`(?:href|src)="([^"]*)"`).FindAllStringSubmatch(page.raw, -1)
	for _, f := range files {
		if f[1] == "data:," { // no icon
			continue
		}
		if !strings.HasPrefix(f[1], "/dashboard/") {
			t.Errorf("the page loads %s", f[1])
		}
		if got := s.get(f[1], ""); got.status != 200 || strings.Contains(got.raw, "://") {
			t.Errorf("%s: status %d, or it names another host", f[1], got.status)
		}
	}
	if len(files) != 3 {
		t.Errorf("%d files, want 3", len(files))
	}
	s.want(s.get("/dashboard/", ""), 404, "not_found")
	s.want(s.get("/dashboard/index.html", ""), 404, "not_found")
	s.want(s.do("POST", "/dashboard", "", "", ""), 404, "not_found")
}

func TestDashboardMayOnlyUseItsOwnService(t *testing.T) {
	s := start(t)
	w := httptest.NewRecorder()
	s.v.ServeHTTP(w, httptest.NewRequest("GET", "/dashboard", nil))
	if got := w.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("content type %s", got)
	}
	policy := w.Header().Get("Content-Security-Policy")
	for _, part := range []string{"default-src 'none'", "script-src 'self' 'unsafe-eval';", "connect-src 'self'"} {
		if !strings.Contains(policy, part) {
			t.Errorf("the policy %q lacks %q", policy, part)
		}
	}
}
