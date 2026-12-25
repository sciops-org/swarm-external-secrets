// Command mock-bitwarden-server serves the SDK read-by-ID contract over
// loopback HTTPS with synthetic credentials for the Swarm smoke test.
package main

import (
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	server := httptest.NewTLSServer(http.HandlerFunc(readSecret))
	defer server.Close()

	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile("ca.pem", cert, 0o600); err != nil {
		log.Fatal(err)
	}
	fmt.Println(server.URL)
	<-stop
}

func readSecret(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if r.Method != http.MethodGet || r.RequestURI != "/rest/api/1/secret" ||
		r.Header.Get("Content-Type") != "application/json" ||
		json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil ||
		req.ID != "a977304e-7bce-412f-8e91-a50b308c1390" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	var value string
	switch r.Header.Get("Warden-Access-Token") {
	case "smoke-one":
		value = "  {\"value\":\"one\"}\n"
	case "smoke-two":
		value = "two\nsecond line\n"
	case "smoke-denied":
		http.Error(w, "denied-canary", http.StatusBadRequest)
		if err := os.WriteFile("denied", nil, 0o600); err != nil {
			log.Print(err)
		}
		return
	default:
		http.Error(w, "unexpected token", http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"id": req.ID, "value": value})
}
