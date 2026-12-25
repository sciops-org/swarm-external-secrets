package providers

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/docker/go-plugins-helpers/secrets"
)

const bitwardenTestID = "a977304e-7bce-412f-8e91-a50b308c1390"

func bitwardenTestConfig(t *testing.T, handler http.HandlerFunc) map[string]string {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	token := filepath.Join(dir, "token")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(ca, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("token-canary\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"BITWARDEN_SDK_SERVER_URL":    server.URL,
		"BITWARDEN_SDK_CA_FILE":       ca,
		"BITWARDEN_ACCESS_TOKEN_FILE": token,
	}
}

func newBitwardenTestProvider(t *testing.T, settings map[string]string) *BitwardenProvider {
	t.Helper()
	b := &BitwardenProvider{}
	if err := b.Initialize(settings); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func TestBitwardenConfiguration(t *testing.T) {
	provider, err := CreateProvider("BITWARDEN")
	if err != nil || provider.GetProviderName() != "bitwarden" || provider.SupportsRotation() ||
		provider.GetSecretFieldLabel() != "bitwarden_secret_id" || !slices.Contains(GetSupportedProviders(), "bitwarden") {
		t.Fatal("incorrect provider registration")
	}
	info, err := GetProviderInfo("bitwarden")
	if err != nil || !strings.Contains(info["env_vars"], "BITWARDEN_ACCESS_TOKEN_FILE") {
		t.Fatal("missing provider configuration metadata")
	}
	cfg := bitwardenTestConfig(t, nil)
	delete(cfg, "BITWARDEN_SDK_SERVER_URL")
	b := newBitwardenTestProvider(t, cfg)
	if b.endpoint != "https://127.0.0.1:9998/rest/api/1/secret" || b.client.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("expected a direct connection to the loopback helper")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"http://127.0.0.1", "https://localhost", "https://192.0.2.1:9998",
		"https://token-canary@127.0.0.1", "https://127.0.0.1/path", "https://127.0.0.1?",
		"https://127.0.0.1:0", "https://127.0.0.1:65536", "https://127.0.0.1#fragment",
	} {
		if validBitwardenURL(raw, true) {
			t.Error("accepted invalid helper origin")
		}
	}
	if !validBitwardenURL("https://[::1]:8443/", true) {
		t.Error("IPv6 loopback rejected")
	}
	for name, overrides := range map[string]map[string]string{
		"missing token":     {"BITWARDEN_ACCESS_TOKEN_FILE": ""},
		"missing ca":        {"BITWARDEN_SDK_CA_FILE": ""},
		"malformed ca":      {"BITWARDEN_SDK_CA_FILE": cfg["BITWARDEN_ACCESS_TOKEN_FILE"]},
		"insecure helper":   {"BITWARDEN_SDK_SERVER_URL": "http://127.0.0.1"},
		"missing identity":  {"BITWARDEN_API_URL": "https://api.bitwarden.eu"},
		"missing api":       {"BITWARDEN_IDENTITY_URL": "https://identity.bitwarden.eu"},
		"insecure identity": {"BITWARDEN_API_URL": "https://example.org/api", "BITWARDEN_IDENTITY_URL": "http://example.org/identity"},
		"api credentials":   {"BITWARDEN_API_URL": "https://token-canary@example.org/api", "BITWARDEN_IDENTITY_URL": "https://example.org/identity"},
	} {
		t.Run(name, func(t *testing.T) {
			settings := maps.Clone(cfg)
			maps.Copy(settings, overrides)
			if err := provider.Initialize(settings); err == nil || strings.Contains(err.Error(), "token-canary") {
				t.Error("expected sanitized configuration error")
			}
		})
	}
}

func TestBitwardenRead(t *testing.T) {
	for _, tc := range []struct{ name, api, identity string }{
		{"default", "", ""},
		{"eu", "https://api.bitwarden.eu", "https://identity.bitwarden.eu"},
		{"self-hosted", "https://example.org/api/", "https://example.org/identity/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const value = " \n{\"value\":\"nested\",\"key\":\"☃\"}\r\n"
			var calls atomic.Int32
			cfg := bitwardenTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != `{"id":"`+bitwardenTestID+`"}` ||
					r.Method != http.MethodGet || r.RequestURI != "/rest/api/1/secret" ||
					r.Header.Get("Content-Type") != "application/json" ||
					r.Header.Get("Warden-Access-Token") != "token-canary" ||
					r.Header.Get("Warden-Api-Url") != strings.TrimSuffix(tc.api, "/") ||
					r.Header.Get("Warden-Identity-Url") != strings.TrimSuffix(tc.identity, "/") ||
					r.Header.Get("Warden-State-Path") != "" {
					t.Error("unexpected SDK request")
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"id": bitwardenTestID, "value": value, "note": "note-canary"})
			})
			cfg["BITWARDEN_API_URL"], cfg["BITWARDEN_IDENTITY_URL"] = tc.api, tc.identity
			b := newBitwardenTestProvider(t, cfg)
			path := b.BuildSecretPath(secrets.Request{SecretName: "alias", SecretLabels: map[string]string{
				"bitwarden_secret_id": strings.ToUpper(bitwardenTestID),
				"Warden-Api-Url":      "https://untrusted.example", "Warden-State-Path": "/tmp/state",
			}})
			got, err := b.GetSecret(t.Context(), &SecretInfo{SecretPath: path, SecretField: "value"})
			if err != nil || string(got) != value || calls.Load() != 1 {
				t.Errorf("expected one successful read preserving the whole value, error %v", err)
			}
		})
	}
}

func TestBitwardenTokenReplacementAndInvalidInput(t *testing.T) {
	var calls atomic.Int32
	cfg := bitwardenTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Warden-Access-Token") != "replacement" {
			http.Error(w, "token-canary", http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, `{"id":%q,"value":"ok"}`, bitwardenTestID)
	})
	b := newBitwardenTestProvider(t, cfg)
	for _, path := range []string{
		b.BuildSecretPath(secrets.Request{SecretName: bitwardenTestID}),
		"token-canary", "00000000-0000-0000-0000-000000000000",
		strings.ReplaceAll(bitwardenTestID, "-", ""), "urn:uuid:" + bitwardenTestID, "{" + bitwardenTestID + "}",
	} {
		if _, err := b.GetSecret(t.Context(), &SecretInfo{SecretPath: path}); err == nil || strings.Contains(err.Error(), "token-canary") {
			t.Fatal("expected sanitized ID error")
		}
	}
	info := &SecretInfo{SecretPath: bitwardenTestID}
	for _, token := range []string{"", " \t", "one\ntwo", "token-canary\r\nInjected: yes", strings.Repeat("a", 8193), "replacement\n"} {
		if err := os.WriteFile(b.tokenFile+".tmp", []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(b.tokenFile+".tmp", b.tokenFile); err != nil {
			t.Fatal(err)
		}
		value, err := b.GetSecret(t.Context(), info)
		if token == "replacement\n" {
			if err != nil || string(value) != "ok" {
				t.Fatal("failed to read with replacement token")
			}
		} else if err == nil || strings.Contains(err.Error(), "token-canary") {
			t.Fatal("expected sanitized token error")
		}
	}
	if err := os.Remove(b.tokenFile); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GetSecret(t.Context(), info); err == nil || calls.Load() != 1 {
		t.Fatal("invalid input or removed credentials must fail before contacting the server")
	}
	outside := filepath.Join(t.TempDir(), "another-token")
	if err := os.WriteFile(outside, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, b.tokenFile); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GetSecret(t.Context(), info); err == nil || calls.Load() != 1 {
		t.Fatal("a replacement symlink escaped the token directory")
	}
}

func TestBitwardenRejectsInvalidResponses(t *testing.T) {
	const prefix = `{"id":"` + bitwardenTestID + `","value":`
	for name, body := range map[string]string{
		"malformed":        prefix + `"canary"`,
		"trailing":         prefix + `"canary"} {}`,
		"empty":            prefix + `""}`,
		"missing":          `{"id":"` + bitwardenTestID + `","note":"canary"}`,
		"null":             prefix + "null}",
		"object":           prefix + `{"key":"canary"}}`,
		"missing id":       `{"value":"canary"}`,
		"wrong id":         `{"id":"bf6840b7-2acd-4a92-98ec-11614ab5f217","value":"canary"}`,
		"oversized secret": prefix + `"` + strings.Repeat("x", 500*1024) + `"}`,
		"oversized record": prefix + `"canary"}` + strings.Repeat(" ", bitwardenMaxResponse),
		"invalid utf8":     prefix + "\"\xff\"}",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := bitwardenTestConfig(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, body)
			})
			b := newBitwardenTestProvider(t, cfg)
			got, err := b.GetSecret(t.Context(), &SecretInfo{SecretPath: bitwardenTestID})
			if got != nil || err == nil || strings.Contains(err.Error(), "canary") {
				t.Fatal("expected sanitized invalid record error")
			}
		})
	}
}

func TestBitwardenHTTPFailures(t *testing.T) {
	for _, status := range []int{204, 307, 400, 401, 403, 404, 429, 500, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			cfg := bitwardenTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", "/canary")
				http.Error(w, r.Header.Get("Warden-Access-Token")+" value-canary", status)
			})
			b := newBitwardenTestProvider(t, cfg)
			got, err := b.GetSecret(t.Context(), &SecretInfo{SecretPath: bitwardenTestID})
			if calls.Load() != 1 || got != nil || err == nil || strings.Contains(err.Error(), "canary") ||
				!strings.Contains(err.Error(), fmt.Sprint(status)) {
				t.Fatal("expected one request and a status-only failure")
			}
		})
	}
}

func TestBitwardenTLSVerification(t *testing.T) {
	cfg := bitwardenTestConfig(t, func(http.ResponseWriter, *http.Request) {
		t.Error("sent credentials over unverified TLS")
	})
	b := newBitwardenTestProvider(t, cfg)
	transport := b.client.Transport.(*http.Transport)
	transport.TLSClientConfig.ServerName = "wrong.example"
	_, err := b.GetSecret(t.Context(), &SecretInfo{SecretPath: bitwardenTestID})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatal("expected a certificate verification error")
	}
}

func TestBitwardenCancellation(t *testing.T) {
	started := make(chan struct{}, bitwardenMaxConcurrent)
	release := make(chan struct{})
	cfg := bitwardenTestConfig(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	defer close(release)
	b := newBitwardenTestProvider(t, cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	info := &SecretInfo{SecretPath: bitwardenTestID}
	done := make(chan error, bitwardenMaxConcurrent)
	for range bitwardenMaxConcurrent {
		go func() {
			_, err := b.GetSecret(ctx, info)
			done <- err
		}()
	}
	for range bitwardenMaxConcurrent {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("requests did not reach the server")
		}
	}
	waiting, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	if _, err := b.GetSecret(waiting, info); !errors.Is(err, context.DeadlineExceeded) || len(started) != 0 {
		t.Error("queued request must time out without reaching the server")
	}
	cancel()
	for range bitwardenMaxConcurrent {
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatal("expected cancellation during request")
		}
	}
}
