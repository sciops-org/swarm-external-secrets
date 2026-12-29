//go:build bitwarden && cgo

package providers

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/bitwarden/sdk-go/v2"
	"github.com/docker/go-plugins-helpers/secrets"
)

const bitwardenTestID = "a977304e-7bce-412f-8e91-a50b308c1390"

type bitwardenStub struct {
	sdk.BitwardenClientInterface
	sdk.SecretsInterface
	login func(string, *string) error
	get   func(string) (*sdk.SecretResponse, error)
	close func()
}

func (s *bitwardenStub) AccessTokenLogin(token string, state *string) error {
	if s.login != nil {
		return s.login(token, state)
	}
	return nil
}

func (s *bitwardenStub) Secrets() sdk.SecretsInterface              { return s }
func (s *bitwardenStub) Get(id string) (*sdk.SecretResponse, error) { return s.get(id) }
func (s *bitwardenStub) Close()                                     { s.close() }

func bitwardenTestConfig(t *testing.T) map[string]string {
	t.Helper()
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("token-canary\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"BITWARDEN_ACCESS_TOKEN_FILE": token}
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
	cfg := bitwardenTestConfig(t)
	for _, raw := range []string{
		"http://127.0.0.1", "https://token-canary@127.0.0.1", "https://host/api?",
		"https://127.0.0.1:0", "https://127.0.0.1:65536", "https://127.0.0.1#fragment",
	} {
		if validBitwardenURL(raw) {
			t.Error("accepted invalid Bitwarden URL")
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
			cfg := bitwardenTestConfig(t)
			cfg["BITWARDEN_API_URL"], cfg["BITWARDEN_IDENTITY_URL"] = tc.api, tc.identity
			b := newBitwardenTestProvider(t, cfg)
			wantAPI, wantIdentity := strings.TrimSuffix(tc.api, "/"), strings.TrimSuffix(tc.identity, "/")
			if tc.name == "default" {
				wantAPI, wantIdentity = "https://api.bitwarden.com", "https://identity.bitwarden.com"
			}
			var logins, reads, closes int
			b.newClient = func(api, identity *string) (sdk.BitwardenClientInterface, error) {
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
					get: func(id string) (*sdk.SecretResponse, error) {
						reads++
						if id != bitwardenTestID || logins != 1 {
							t.Error("unexpected SDK lookup")
						}
						return &sdk.SecretResponse{ID: id, Value: value}, nil
					},
					close: func() { closes++ },
				}, nil
			}
			path := b.BuildSecretPath(secrets.Request{SecretName: "alias", SecretLabels: map[string]string{
				"bitwarden_secret_id": strings.ToUpper(bitwardenTestID),
				"BITWARDEN_API_URL":   "https://untrusted.example",
			}})
			got, err := b.GetSecret(t.Context(), &SecretInfo{SecretPath: path, SecretField: "value"})
			if err != nil || string(got) != value || reads != 1 || closes != 1 {
				t.Errorf("expected one successful read preserving the whole value, error %v", err)
			}
		})
	}
}

func TestBitwardenTokenReplacementAndInvalidInput(t *testing.T) {
	b := newBitwardenTestProvider(t, bitwardenTestConfig(t))
	calls := 0
	b.newClient = func(_, _ *string) (sdk.BitwardenClientInterface, error) {
		calls++
		return &bitwardenStub{
			login: func(token string, _ *string) error {
				if token != "replacement" {
					return errors.New("wrong token")
				}
				return nil
			},
			get: func(id string) (*sdk.SecretResponse, error) {
				return &sdk.SecretResponse{ID: id, Value: "ok"}, nil
			},
			close: func() {},
		}, nil
	}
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
	if _, err := b.GetSecret(t.Context(), info); err == nil || calls != 1 {
		t.Fatal("invalid input or removed credentials must fail before contacting the server")
	}
	outside := filepath.Join(t.TempDir(), "another-token")
	if err := os.WriteFile(outside, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, b.tokenFile); err != nil {
		t.Fatal(err)
	}
	if _, err := b.GetSecret(t.Context(), info); err == nil || calls != 1 {
		t.Fatal("a replacement symlink escaped the token directory")
	}
}

func TestBitwardenFailures(t *testing.T) {
	unsafeErr := errors.New("token-canary value-canary")
	for _, tc := range []struct {
		name                       string
		initErr, loginErr, readErr error
		record                     *sdk.SecretResponse
	}{
		{name: "create", initErr: unsafeErr},
		{name: "login", loginErr: unsafeErr},
		{name: "read", readErr: unsafeErr, record: &sdk.SecretResponse{ID: bitwardenTestID, Value: "canary"}},
		{name: "nil record"},
		{name: "wrong ID", record: &sdk.SecretResponse{ID: "bf6840b7-2acd-4a92-98ec-11614ab5f217", Value: "canary"}},
		{name: "missing ID", record: &sdk.SecretResponse{Value: "canary"}},
		{name: "empty", record: &sdk.SecretResponse{ID: bitwardenTestID}},
		{name: "oversized", record: &sdk.SecretResponse{ID: bitwardenTestID, Value: strings.Repeat("x", 500*1024)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBitwardenTestProvider(t, bitwardenTestConfig(t))
			var closes int
			b.newClient = func(_, _ *string) (sdk.BitwardenClientInterface, error) {
				if tc.initErr != nil {
					return nil, tc.initErr
				}
				return &bitwardenStub{
					login: func(string, *string) error { return tc.loginErr },
					get: func(string) (*sdk.SecretResponse, error) {
						if tc.loginErr != nil {
							t.Error("read attempted after failed login")
						}
						return tc.record, tc.readErr
					},
					close: func() { closes++ },
				}, nil
			}
			got, err := b.GetSecret(t.Context(), &SecretInfo{SecretPath: bitwardenTestID})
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
	b := newBitwardenTestProvider(t, bitwardenTestConfig(t))
	started := make(chan struct{}, bitwardenMaxConcurrent)
	closed := make(chan struct{}, bitwardenMaxConcurrent)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	b.newClient = func(_, _ *string) (sdk.BitwardenClientInterface, error) {
		return &bitwardenStub{
			get: func(id string) (*sdk.SecretResponse, error) {
				started <- struct{}{}
				<-release
				return &sdk.SecretResponse{ID: id, Value: "late"}, nil
			},
			close: func() { closed <- struct{}{} },
		}, nil
	}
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
	if _, err := b.GetSecret(waiting, info); !errors.Is(err, context.DeadlineExceeded) || len(started) != 0 || len(closed) != 0 {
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
