package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMetricsAuthBehindProxyRequiresToken(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "127.0.0.1:12345"

	proxied := httptest.NewRecorder()
	MetricsAuth("", true)(next).ServeHTTP(proxied, req)
	if proxied.Code != http.StatusForbidden {
		t.Fatalf("proxied /metrics status = %d, want %d", proxied.Code, http.StatusForbidden)
	}

	direct := httptest.NewRecorder()
	MetricsAuth("", false)(next).ServeHTTP(direct, req)
	if direct.Code != http.StatusOK {
		t.Fatalf("local /metrics status = %d, want %d", direct.Code, http.StatusOK)
	}
}
