//go:build bitwarden && cgo

package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/docker/go-plugins-helpers/secrets"
	log "github.com/sirupsen/logrus"
)

func TestNewDriver_BitwardenRejectsUntrustedTLS(t *testing.T) {
	var connected atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("credentials sent to an untrusted identity server")
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connected.Store(true)
		}
	}
	server.StartTLS()
	defer server.Close()

	// A syntactically valid dummy token makes the native SDK attempt login.
	const dummy = "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.token-canary:AAAAAAAAAAAAAAAAAAAAAA=="

	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte(dummy), 0o600); err != nil {
		t.Fatal(err)
	}
	for key, setting := range map[string]string{
		"SECRETS_PROVIDER": "bitwarden", "ENABLE_ROTATION": "true", "ENABLE_MONITORING": "false",
		"BITWARDEN_ACCESS_TOKEN_FILE": token,
		"BITWARDEN_API_URL":           server.URL + "/api",
		"BITWARDEN_IDENTITY_URL":      server.URL + "/identity",
	} {
		t.Setenv(key, setting)
	}
	var logs strings.Builder
	defer log.SetOutput(log.StandardLogger().Out)
	log.SetOutput(&logs)
	driver, err := NewDriver()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = driver.Stop() }()
	denied := driver.Get(secrets.Request{SecretName: "db_password", SecretLabels: map[string]string{
		"bitwarden_secret_id": "a977304e-7bce-412f-8e91-a50b308c1390", "secret_reuse": "false",
	}})
	if !connected.Load() {
		t.Fatal("the SDK did not attempt a TLS connection")
	}
	if denied.Value != nil || !strings.Contains(denied.Err, "failed to authenticate") ||
		strings.Contains(denied.Err, "canary") || strings.Contains(logs.String(), "canary") {
		t.Fatal("expected a sanitized SDK authentication failure")
	}
	if driver.provider.SupportsRotation() || len(driver.secretTracker) != 0 {
		t.Fatal("unexpected Bitwarden rotation tracking")
	}
}
