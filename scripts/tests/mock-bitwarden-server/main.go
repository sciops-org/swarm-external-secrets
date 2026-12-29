// Command mock-bitwarden-server serves the two HTTPS endpoints used by the
// native SDK. Only the SDK in the plugin decrypts the synthetic secret values.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

const (
	secretID       = "a977304e-7bce-412f-8e91-a50b308c1390"
	organizationID = "f4e44a7f-1190-432a-9d4a-af96013127cb"

	// Public test payload paired with the dummy access key in the smoke script.
	// https://github.com/bitwarden/sdk-sm/blob/1d71cfffd7c771704d62b0eca103ae5d2c6c04ae/crates/fake-server/src/routes.rs
	payload = "2.E9fE8+M/VWMfhhim1KlCbQ==|eLsHR484S/tJbIkM6spnG/HP65tj9A6Tba7kAAvUp+rYuQmGLixiOCfMsqt5OvBctDfvvr/AesBu7cZimPLyOEhqEAjn52jF0eaI38XZfeOG2VJl0LOf60Wkfh3ryAMvfvLj3G4ZCNYU8sNgoC2+IQ==|lNApuCQ4Pyakfo/wwuuajWNaEX/2MW8/3rjXB/V7n+k="
	// Generated with sdk-go v2.1.0 Secrets().Create against a local fixture
	// using the payload above. Plaintext expectations live in the smoke script.
	key         = "2.33DYZC2zJFZHsH4GgStHNA==|om0wxqdlmlruuGTP0odmhg==|YT+3fioTcqyIUNAi1g7g8V39vMj6n3hWOTsqBu3ZuWw="
	note        = "2.lnzEDBFpygMwI7vEDmt4uA==|MZFsKacOf7AqAiAEO6/NSg==|ViFRpe22wpY5gN6JiiC7OWmvQCjQtnAg229Q7gHunHE="
	firstValue  = "2.PzLGBR5PjhqNrlv7DdS46Q==|V48BqP4WN67/95L0NwkIIcRzGBPwRAdKi6y8Lwd6BOQ=|UDm3YjWxPFka7Q7dobc6E4266pRpbIXKU5rsAA5VqLU="
	secondValue = "2.LVz5aWh+uVEMvE9doAsj8Q==|tPeVVLqBx1SlBsO4wwOxW2dpMyoiSHS2trqT2daZbzE=|y2us/ppegu889v6TNRlBNqXkRT4tSuby/+JY67ZUDK4="
)

func main() {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/connect/token", login)
	mux.HandleFunc("GET /api/secrets/"+secretID, readSecret)
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	fmt.Println("https://" + listener.Addr().String())
	log.Fatal(server.ServeTLS(listener, "cert.pem", "key.pem"))
}

// The SDK reads claims from the test session before fetching a secret.
func session(subject string) string {
	claims := fmt.Sprintf(`{"scope":["api.secrets"],"sub":%q,"exp":4102444800,"organization":%q}`, subject, organizationID)
	return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".AA"
}

func login(w http.ResponseWriter, r *http.Request) {
	secret := r.PostFormValue("client_secret")
	if r.PostFormValue("client_id") != "ec2c1d46-6a4b-4751-a310-af9601317f2d" ||
		(secret != "smoke-one" && secret != "smoke-two" && secret != "smoke-denied") {
		http.Error(w, "unexpected credentials", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": session(secret), "expires_in": 3600, "token_type": "Bearer",
		"scope": "api.secrets", "encrypted_payload": payload,
	})
}

func readSecret(w http.ResponseWriter, r *http.Request) {
	var value string
	switch r.Header.Get("Authorization") {
	case "Bearer " + session("smoke-one"):
		value = firstValue
	case "Bearer " + session("smoke-two"):
		value = secondValue
	case "Bearer " + session("smoke-denied"):
		http.Error(w, "denied-canary", http.StatusForbidden)
		if err := os.WriteFile("denied", nil, 0o600); err != nil {
			log.Print(err)
		}
		return
	default:
		http.Error(w, "unexpected token", http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"id": secretID, "organizationId": organizationID, "key": key, "note": note, "value": value,
		"creationDate": "2025-01-01T00:00:00Z", "revisionDate": "2025-01-01T00:00:00Z",
	})
}
