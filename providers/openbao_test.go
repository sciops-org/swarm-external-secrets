package providers

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/sciops-org/swarm-external-secrets/internal/vaultcompat"
)

const openBaoPathLabel = "openbao_path"

// openBaoProviderFromConfig adapts a config into the provider under test, so the
// shared path helpers can drive OpenBao without a provider-specific signature.
func openBaoProviderFromConfig(cfg vaultcompat.Config) secretPathBuilder {
	return &OpenBaoProvider{config: cfg}
}

// TestOpenBaoProvider_BuildSecretPath runs the shared KV v1/v2 path matrix with
// the OpenBao path label.
func TestOpenBaoProvider_BuildSecretPath(t *testing.T) {
	runSharedKVPathCases(t, openBaoPathLabel, openBaoProviderFromConfig)
}

// TestOpenBaoProvider_Initialize_RejectsUnsupportedKVVersion keeps the
// OpenBao-specific contract: Initialize names OPENBAO_KV_VERSION when it fails.
func TestOpenBaoProvider_Initialize_RejectsUnsupportedKVVersion(t *testing.T) {
	runUnsupportedKVVersionRejection(t, "OPENBAO_KV_VERSION", func(config map[string]string) error {
		return (&OpenBaoProvider{}).Initialize(config)
	})
}

func TestParseOpenBaoConfig_KVVersionDefault(t *testing.T) {
	runKVVersionConfigDefaults(t, "OPENBAO_KV_VERSION", vaultcompat.ParseOpenBaoConfig)
}

func TestNormalizeOpenBaoKVVersion(t *testing.T) {
	runKVVersionNormalizationCases(t, vaultcompat.NormalizeOpenBaoKVVersion)
}

// TestOpenBaoProvider_BuildSecretPathThroughConfig proves the provider
// configuration (ParseOpenBaoConfig + NormalizeOpenBaoKVVersion) drives path
// construction end to end; invalid values never reach path construction because
// Initialize rejects them first (see the rejection test above).
func TestOpenBaoProvider_BuildSecretPathThroughConfig(t *testing.T) {
	runSharedKVVersionConfigDrivenPath(t, "OPENBAO_KV_VERSION",
		vaultcompat.ParseOpenBaoConfig,
		vaultcompat.NormalizeOpenBaoKVVersion,
		openBaoProviderFromConfig)
}

func TestOpenBaoProvider_GetSecret_Base64Decode(t *testing.T) {
	runSharedBase64DecodeCases(t, func(serverURL string) SecretsProvider {
		provider := &OpenBaoProvider{}
		if err := provider.Initialize(map[string]string{
			"OPENBAO_ADDR":  serverURL,
			"OPENBAO_TOKEN": "test-token",
		}); err != nil {
			t.Fatalf("Initialize() error = %v", err)
		}
		if got := provider.GetProviderName(); got != "openbao" {
			t.Fatalf("GetProviderName() = %q, want openbao", got)
		}
		return provider
	})
}

func TestParseOpenBaoConfig_Namespace(t *testing.T) {
	t.Setenv("OPENBAO_NAMESPACE", "")
	if got := vaultcompat.ParseOpenBaoConfig(map[string]string{}).Namespace; got != "" {
		t.Fatalf("default Namespace = %q, want empty", got)
	}
	got := vaultcompat.ParseOpenBaoConfig(map[string]string{"OPENBAO_NAMESPACE": " team-a/ "}).Namespace
	if got != "team-a/" {
		t.Fatalf("Namespace = %q, want team-a/", got)
	}
}

// TestOpenBaoProvider_NamespaceHeader checks that OPENBAO_NAMESPACE reaches
// OpenBao on both the AppRole login and the secret read, so auth and mount
// paths can stay relative to the namespace (issue #211).
func TestOpenBaoProvider_NamespaceHeader(t *testing.T) {
	cases := map[string]string{"set": "team-a", "unset": ""}
	for name, namespace := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv("BAO_NAMESPACE", "")
			t.Setenv("VAULT_NAMESPACE", "")
			var mu sync.Mutex
			seen := map[string]string{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				seen[r.URL.Path] = r.Header.Get("X-Vault-Namespace")
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/auth/approle/login":
					_, _ = w.Write([]byte(`{"auth":{"client_token":"ns-token"}}`))
				case "/v1/kv/data/app1":
					_, _ = w.Write([]byte(`{"data":{"data":{"api_key":"v1"}}}`))
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(server.Close)

			config := map[string]string{
				"OPENBAO_ADDR":        server.URL,
				"OPENBAO_AUTH_METHOD": "approle",
				"OPENBAO_ROLE_ID":     "role",
				"OPENBAO_SECRET_ID":   "secret",
				"OPENBAO_MOUNT_PATH":  "kv",
			}
			if namespace != "" {
				config["OPENBAO_NAMESPACE"] = namespace
			}
			provider := &OpenBaoProvider{}
			if err := provider.Initialize(config); err != nil {
				t.Fatalf("Initialize() error = %v", err)
			}
			t.Cleanup(func() { _ = provider.Close() })

			got, err := provider.GetSecret(t.Context(), &SecretInfo{SecretPath: "kv/data/app1", SecretField: "api_key"})
			if err != nil || string(got) != "v1" {
				t.Fatalf("GetSecret() = %q, %v; want v1", got, err)
			}

			mu.Lock()
			defer mu.Unlock()
			for _, path := range []string{"/v1/auth/approle/login", "/v1/kv/data/app1"} {
				header, ok := seen[path]
				if !ok {
					t.Fatalf("no request to %s; saw %v", path, seen)
				}
				if header != namespace {
					t.Errorf("%s X-Vault-Namespace = %q, want %q", path, header, namespace)
				}
			}
		})
	}
}
