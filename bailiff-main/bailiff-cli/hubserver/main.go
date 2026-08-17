// bailiff-hub is the hosted counterpart of `bailiff hub`: a single-binary
// server that receives audit-trail pushes from bailiff CLIs (`bailiff hub
// sync`), re-verifies each trail's hash chain on ingest, anchors every push's
// chain head with a server-side timestamp, and serves a fleet view across
// projects plus the same per-project page the local hub renders.
//
// It is deliberately pure Go with file-backed storage: one container, one
// data volume, nothing else to operate. It binds loopback by default;
// serving a team means fronting it with the deployment's own proxy and SSO —
// viewer access control is the boundary's job, the push token guards writes.
package main

import (
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
)

//go:embed webui
var webuiFS embed.FS

// authEnvVar names the environment variable the push token is read from.
// An env var rather than a flag so the token never appears in process lists.
const authEnvVar = "BAILIFF_HUB_TOKEN"

func main() {
	addr := flag.String("addr", "127.0.0.1:8421", "address to serve on (bind beyond loopback only behind your own proxy/SSO)")
	dataDir := flag.String("data", "bailiff-hub-data", "directory holding per-project audit trails and anchors")
	noAuth := flag.Bool("no-auth", false, "accept pushes without a token (trusted networks only)")
	flag.Parse()

	token := os.Getenv(authEnvVar)
	if token == "" && !*noAuth {
		fmt.Fprintf(os.Stderr, "bailiff-hub: %s is unset; set a push token, or pass --no-auth to accept unauthenticated pushes\n", authEnvVar)
		os.Exit(1)
	}
	if err := os.MkdirAll(*dataDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "bailiff-hub: cannot create data directory: %v\n", err)
		os.Exit(1)
	}

	srv := &server{store: &store{dataDir: *dataDir}, token: token}
	fmt.Printf("bailiff-hub serving at http://%s (data: %s)\n", *addr, *dataDir)
	if err := http.ListenAndServe(*addr, srv.routes()); err != nil {
		fmt.Fprintf(os.Stderr, "bailiff-hub: %v\n", err)
		os.Exit(1)
	}
}

// routes wires the API and the embedded UI.
func (s *server) routes() *http.ServeMux {
	ui, err := fs.Sub(webuiFS, "webui")
	if err != nil {
		panic(err) // embedded tree is fixed at build time; this cannot fail in a correct build
	}
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServerFS(ui))
	mux.HandleFunc("POST /api/v1/push", s.handlePush)
	mux.HandleFunc("GET /api/v1/fleet", s.handleFleet)
	mux.HandleFunc("GET /api/v1/project/{slug}", s.handleProject)
	mux.HandleFunc("GET /api/v1/project/{slug}/evidence", s.handleEvidence)
	return mux
}
