package main

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/docker/go-plugins-helpers/secrets"
	log "github.com/sirupsen/logrus"

	"github.com/sciops-org/swarm-external-secrets/internal/bitwarden"
	"github.com/sciops-org/swarm-external-secrets/providers"
)

const bitwardenTestID = "a977304e-7bce-412f-8e91-a50b308c1390"

type bitwardenStub struct {
	login func(string, *string) error
	get   func(string) (*bitwarden.Secret, error)
	close func()
}

func (s *bitwardenStub) AccessTokenLogin(token string, state *string) error {
	if s.login != nil {
		return s.login(token, state)
	}
	return nil
}

func (s *bitwardenStub) Get(id string) (*bitwarden.Secret, error) { return s.get(id) }
func (s *bitwardenStub) Close()                                   { s.close() }

func bitwardenTestConfig(t *testing.T) map[string]string {
	t.Helper()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("token-canary\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"BITWARDEN_ACCESS_TOKEN_FILE": token}
}

func newBitwardenTestReader(t *testing.T, settings map[string]string, newClient bitwarden.ClientFactory) *bitwarden.Reader {
	t.Helper()
	reader, err := bitwarden.NewReader(settings, newClient)
	if err != nil {
		t.Fatal(err)
	}
	return reader
}

func TestBitwardenRegistration(t *testing.T) {
	provider, err := providers.CreateProvider("BITWARDEN")
	if !slices.Contains(providers.GetSupportedProviders(), "bitwarden") {
		if provider != nil || err == nil || !strings.Contains(err.Error(), "BITWARDEN=true") {
			t.Fatal("expected Bitwarden build instructions")
		}
		return
	}
	if err != nil || provider.GetProviderName() != "bitwarden" || provider.SupportsRotation() ||
		provider.GetSecretFieldLabel() != "bitwarden_secret_id" {
		t.Fatal("incorrect provider registration")
	}
	info, err := providers.GetProviderInfo("bitwarden")
	if err != nil || !strings.Contains(info["env_vars"], "BITWARDEN_ACCESS_TOKEN_FILE") {
		t.Fatal("missing provider configuration metadata")
	}
	if path := provider.BuildSecretPath(secrets.Request{SecretName: bitwardenTestID}); path != "" {
		t.Fatal("the Docker secret name must not be used as a Bitwarden ID")
	}
	path := provider.BuildSecretPath(secrets.Request{SecretName: "alias", SecretLabels: map[string]string{
		"bitwarden_secret_id": bitwardenTestID,
	}})
	if path != bitwardenTestID {
		t.Fatal("expected the UUID from the Bitwarden label")
	}
}

func TestBitwardenConfiguration(t *testing.T) {
	cfg := bitwardenTestConfig(t)
	for _, raw := range []string{
		"http://127.0.0.1", "https://token-canary@127.0.0.1", "https://host/api?",
		"https://127.0.0.1:0", "https://127.0.0.1:65536", "https://127.0.0.1#fragment",
	} {
		settings := maps.Clone(cfg)
		settings["BITWARDEN_API_URL"] = raw
		settings["BITWARDEN_IDENTITY_URL"] = "https://example.org/identity"
		if _, err := bitwarden.NewReader(settings, nil); err == nil || strings.Contains(err.Error(), "token-canary") {
			t.Error("expected sanitized URL error")
		}
	}
	for name, overrides := range map[string]map[string]string{
		"missing token":     {"BITWARDEN_ACCESS_TOKEN_FILE": ""},
		"missing identity":  {"BITWARDEN_API_URL": "https://api.bitwarden.eu"},
		"missing api":       {"BITWARDEN_IDENTITY_URL": "https://identity.bitwarden.eu"},
		"insecure identity": {"BITWARDEN_API_URL": "https://example.org/api", "BITWARDEN_IDENTITY_URL": "http://example.org/identity"},
		"api credentials":   {"BITWARDEN_API_URL": "https://token-canary@example.org/api", "BITWARDEN_IDENTITY_URL": "https://example.org/identity"},
	} {
		t.Run(name, func(t *testing.T) {
			settings := maps.Clone(cfg)
			maps.Copy(settings, overrides)
			if _, err := bitwarden.NewReader(settings, nil); err == nil || strings.Contains(err.Error(), "token-canary") {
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
			cfg := bitwardenTestConfig(t)
			cfg["BITWARDEN_API_URL"], cfg["BITWARDEN_IDENTITY_URL"] = tc.api, tc.identity
			wantAPI, wantIdentity := strings.TrimSuffix(tc.api, "/"), strings.TrimSuffix(tc.identity, "/")
			if tc.name == "default" {
				wantAPI, wantIdentity = "https://api.bitwarden.com", "https://identity.bitwarden.com"
			}
			var logins, reads, closes int
			reader := newBitwardenTestReader(t, cfg, func(api, identity *string) (bitwarden.Client, error) {
				if *api != wantAPI || *identity != wantIdentity {
					t.Error("unexpected SDK endpoints")
				}
				return &bitwardenStub{
					login: func(token string, state *string) error {
						logins++
						if token != "token-canary" || state != nil {
							t.Error("expected token file login without persisted state")
						}
						return nil
					},
					get: func(id string) (*bitwarden.Secret, error) {
						reads++
						if id != bitwardenTestID || logins != 1 {
							t.Error("unexpected SDK lookup")
						}
						return &bitwarden.Secret{ID: id, Value: value}, nil
					},
					close: func() { closes++ },
				}, nil
			})
			got, err := reader.GetSecret(t.Context(), strings.ToUpper(bitwardenTestID))
			if err != nil || string(got) != value || reads != 1 || closes != 1 {
				t.Errorf("expected one successful read preserving the whole value, error %v", err)
			}
		})
	}
}

func TestBitwardenTokenReplacementAndInvalidInput(t *testing.T) {
	cfg := bitwardenTestConfig(t)
	tokenFile := cfg["BITWARDEN_ACCESS_TOKEN_FILE"]
	calls := 0
	reader := newBitwardenTestReader(t, cfg, func(_, _ *string) (bitwarden.Client, error) {
		calls++
		return &bitwardenStub{
			login: func(token string, _ *string) error {
				if token != "replacement" {
					return errors.New("wrong token")
				}
				return nil
			},
			get: func(id string) (*bitwarden.Secret, error) {
				return &bitwarden.Secret{ID: id, Value: "ok"}, nil
			},
			close: func() {},
		}, nil
	})
	for _, path := range []string{
		"",
		"token-canary", "00000000-0000-0000-0000-000000000000",
		strings.ReplaceAll(bitwardenTestID, "-", ""), "urn:uuid:" + bitwardenTestID, "{" + bitwardenTestID + "}",
	} {
		if _, err := reader.GetSecret(t.Context(), path); err == nil || strings.Contains(err.Error(), "token-canary") {
			t.Fatal("expected sanitized ID error")
		}
	}
	for _, token := range []string{"", " \t", "one\ntwo", "token-canary\r\nInjected: yes", strings.Repeat("a", 8193), "replacement\n"} {
		if err := os.WriteFile(tokenFile+".tmp", []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tokenFile+".tmp", tokenFile); err != nil {
			t.Fatal(err)
		}
		value, err := reader.GetSecret(t.Context(), bitwardenTestID)
		if token == "replacement\n" {
			if err != nil || string(value) != "ok" {
				t.Fatal("failed to read with replacement token")
			}
		} else if err == nil || strings.Contains(err.Error(), "token-canary") {
			t.Fatal("expected sanitized token error")
		}
	}
	if err := os.Remove(tokenFile); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.GetSecret(t.Context(), bitwardenTestID); err == nil || calls != 1 {
		t.Fatal("invalid input or removed credentials must fail before contacting the server")
	}
	outside := filepath.Join(t.TempDir(), "another-token")
	if err := os.WriteFile(outside, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, tokenFile); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.GetSecret(t.Context(), bitwardenTestID); err == nil || calls != 1 {
		t.Fatal("a replacement symlink escaped the token directory")
	}
}

func TestBitwardenFailures(t *testing.T) {
	unsafeErr := errors.New("token-canary value-canary")
	for _, tc := range []struct {
		name                       string
		initErr, loginErr, readErr error
		record                     *bitwarden.Secret
	}{
		{name: "create", initErr: unsafeErr},
		{name: "login", loginErr: unsafeErr},
		{name: "read", readErr: unsafeErr, record: &bitwarden.Secret{ID: bitwardenTestID, Value: "canary"}},
		{name: "nil record"},
		{name: "wrong ID", record: &bitwarden.Secret{ID: "bf6840b7-2acd-4a92-98ec-11614ab5f217", Value: "canary"}},
		{name: "missing ID", record: &bitwarden.Secret{Value: "canary"}},
		{name: "empty", record: &bitwarden.Secret{ID: bitwardenTestID}},
		{name: "oversized", record: &bitwarden.Secret{ID: bitwardenTestID, Value: strings.Repeat("x", 500*1024)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var closes int
			reader := newBitwardenTestReader(t, bitwardenTestConfig(t), func(_, _ *string) (bitwarden.Client, error) {
				if tc.initErr != nil {
					return nil, tc.initErr
				}
				return &bitwardenStub{
					login: func(string, *string) error { return tc.loginErr },
					get: func(string) (*bitwarden.Secret, error) {
						if tc.loginErr != nil {
							t.Error("read attempted after failed login")
						}
						return tc.record, tc.readErr
					},
					close: func() { closes++ },
				}, nil
			})
			got, err := reader.GetSecret(t.Context(), bitwardenTestID)
			if got != nil || err == nil || strings.Contains(err.Error(), "canary") {
				t.Fatal("expected a sanitized failure without a secret value")
			}
			if tc.initErr == nil && closes != 1 {
				t.Fatal("expected exactly one client close")
			}
		})
	}
}

func TestBitwardenCancellation(t *testing.T) {
	const bitwardenMaxConcurrent = 4
	started := make(chan struct{}, bitwardenMaxConcurrent)
	closed := make(chan struct{}, bitwardenMaxConcurrent)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	reader := newBitwardenTestReader(t, bitwardenTestConfig(t), func(_, _ *string) (bitwarden.Client, error) {
		return &bitwardenStub{
			get: func(id string) (*bitwarden.Secret, error) {
				started <- struct{}{}
				<-release
				return &bitwarden.Secret{ID: id, Value: "late"}, nil
			},
			close: func() { closed <- struct{}{} },
		}, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, bitwardenMaxConcurrent)
	for range bitwardenMaxConcurrent {
		go func() {
			_, err := reader.GetSecret(ctx, bitwardenTestID)
			done <- err
		}()
	}
	for range bitwardenMaxConcurrent {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("requests did not reach the SDK")
		}
	}
	cancel()
	for range bitwardenMaxConcurrent {
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal("expected cancellation during request")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("canceled request waited for a native call")
		}
	}
	waiting, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	if _, err := reader.GetSecret(waiting, bitwardenTestID); !errors.Is(err, context.DeadlineExceeded) || len(started) != 0 || len(closed) != 0 {
		t.Fatal("a blocked SDK call must retain its client and slot")
	}
	unblock()
	for range bitwardenMaxConcurrent {
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("client leaked after cancellation")
		}
	}
}

func TestNewDriver_BitwardenRejectsUntrustedTLS(t *testing.T) {
	if !slices.Contains(providers.GetSupportedProviders(), "bitwarden") {
		t.Skip("requires the native Bitwarden SDK")
	}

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
		"bitwarden_secret_id": bitwardenTestID, "secret_reuse": "false",
		"BITWARDEN_IDENTITY_URL": "https://127.0.0.1:1/identity",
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
