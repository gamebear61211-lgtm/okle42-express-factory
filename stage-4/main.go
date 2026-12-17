// Command exposure serves the Exposure HTTP API.
package main

import (
	"log"
	"net/http"
	"os"
	"time"
)

const dataDir = "/data"

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	handler, err := newServer(dataDir)
	if err != nil {
		log.Fatalf("open the journal: %v", err)
	}
	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}
