package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGuardLocalAPI(t *testing.T) {
	const addr = "127.0.0.1:5555"
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	h := guardLocalAPI(addr, ok)

	cases := []struct {
		name   string
		method string
		path   string
		host   string
		origin string
		header bool
		want   int
	}{
		{"static asset", http.MethodGet, "/", addr, "", false, http.StatusOK},
		{"state with header", http.MethodGet, "/api/state", addr, "", true, http.StatusOK},
		{"post with header", http.MethodPost, "/api/send", addr, "http://" + addr, true, http.StatusOK},
		{"missing header", http.MethodPost, "/api/send", addr, "", false, http.StatusForbidden},
		{"dns rebinding host", http.MethodPost, "/api/send", "evil.example:5555", "", true, http.StatusForbidden},
		{"cross origin", http.MethodPost, "/api/send", addr, "https://evil.example", true, http.StatusForbidden},
		{"get on post route", http.MethodGet, "/api/send", addr, "", true, http.StatusMethodNotAllowed},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.header {
				req.Header.Set("X-HackDrop", "1")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("got %d, want %d", rec.Code, tc.want)
			}
		})
	}
}
