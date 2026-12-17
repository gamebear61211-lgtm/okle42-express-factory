// Command exposure serves the Exposure HTTP API.
package main

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const dataDir = "/data"

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	journal, err := openJournal(filepath.Join(dataDir, "journal"))
	if err != nil {
		log.Fatalf("open journal: %v", err)
	}
	defer journal.Close()

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           http.HandlerFunc(serve),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

// openJournal opens the file that holds the service's state, creating it on
// the first start.
func openJournal(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
}
