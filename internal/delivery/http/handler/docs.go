package handler

import "net/http"

// DocsRedoc serves a minimal HTML page that loads the OpenAPI spec.
func DocsRedoc(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Only the documentation page needs the Redoc script and generated styles.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src https://cdn.redoc.ly; connect-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; worker-src blob:; frame-ancestors 'none'")
	_, _ = w.Write([]byte(`<!doctype html>
<html>
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width,initial-scale=1" />
    <title>Auth Service Docs</title>
  </head>
  <body>
    <redoc spec-url="/openapi.yaml"></redoc>
    <script src="https://cdn.redoc.ly/redoc/latest/bundles/redoc.standalone.js"></script>
  </body>
</html>`))
}
