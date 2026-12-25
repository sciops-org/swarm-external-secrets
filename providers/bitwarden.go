package providers

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/docker/go-plugins-helpers/secrets"
	"github.com/google/uuid"
)

const (
	bitwardenIDLabel       = "bitwarden_secret_id"
	bitwardenDefaultServer = "https://127.0.0.1:9998"
	bitwardenMaxResponse   = 4 << 20 // Include escaped JSON and SDK metadata.
	bitwardenMaxConcurrent = 4
)

// BitwardenProvider reads one Secrets Manager record through the local
// External Secrets SDK server. Only the helper needs the native Bitwarden SDK.
type BitwardenProvider struct {
	client      *http.Client
	endpoint    string
	tokenFile   string
	apiURL      string
	identityURL string
	slots       chan struct{}
}

func (b *BitwardenProvider) GetProviderName() string     { return "bitwarden" }
func (b *BitwardenProvider) GetSecretFieldLabel() string { return bitwardenIDLabel }
func (b *BitwardenProvider) SupportsRotation() bool      { return false }

func (b *BitwardenProvider) BuildSecretPath(req secrets.Request) string {
	return req.SecretLabels[bitwardenIDLabel]
}

func (b *BitwardenProvider) Initialize(config map[string]string) error {
	server := cmp.Or(config["BITWARDEN_SDK_SERVER_URL"], bitwardenDefaultServer)
	api := config["BITWARDEN_API_URL"]
	identity := config["BITWARDEN_IDENTITY_URL"]
	if (api == "") != (identity == "") {
		return errors.New("BITWARDEN_API_URL and BITWARDEN_IDENTITY_URL must be configured together")
	}
	if !validBitwardenURL(server, true) {
		return errors.New("BITWARDEN_SDK_SERVER_URL must be an HTTPS origin with a loopback IP")
	}
	if api != "" && (!validBitwardenURL(api, false) || !validBitwardenURL(identity, false)) {
		return errors.New("both Bitwarden API and identity URLs must use HTTPS without credentials, queries or fragments")
	}

	tokenFile := config["BITWARDEN_ACCESS_TOKEN_FILE"]
	if _, err := readBitwardenToken(tokenFile); err != nil {
		return err
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(config["BITWARDEN_SDK_CA_FILE"])
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return errors.New("BITWARDEN_SDK_CA_FILE must point to a readable PEM CA certificate")
	}

	b.endpoint = strings.TrimSuffix(server, "/") + "/rest/api/1/secret"
	b.tokenFile = tokenFile
	b.apiURL = strings.TrimRight(api, "/")
	b.identityURL = strings.TrimRight(identity, "/")
	b.slots = make(chan struct{}, bitwardenMaxConcurrent)
	// Only the configured helper may receive the token. No environment
	// proxies, system roots, or redirects (including same-host redirects).
	b.client = &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			IdleConnTimeout:     90 * time.Second,
			MaxIdleConnsPerHost: bitwardenMaxConcurrent,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return nil
}

func validBitwardenURL(raw string, local bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(raw, "?# \\") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return false
		}
	}
	return !local || (net.ParseIP(u.Hostname()).IsLoopback() && (u.EscapedPath() == "" || u.EscapedPath() == "/"))
}

func readBitwardenToken(path string) (string, error) {
	const limit = 8192
	// A replacement symlink must stay inside the configured directory.
	file, err := os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return "", errors.New("BITWARDEN_ACCESS_TOKEN_FILE must point to a readable machine account token")
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	token := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if err != nil || len(raw) > limit || token == "" || strings.IndexFunc(token, func(r rune) bool {
		return r < '!' || r > '~'
	}) >= 0 {
		return "", errors.New("BITWARDEN_ACCESS_TOKEN_FILE must contain one nonempty token")
	}
	return token, nil
}

func (b *BitwardenProvider) GetSecret(ctx context.Context, info *SecretInfo) ([]byte, error) {
	id, err := uuid.Parse(info.SecretPath)
	if err != nil || len(info.SecretPath) != 36 || id == uuid.Nil {
		return nil, errors.New("bitwarden_secret_id must be a nonzero hyphenated UUID")
	}

	// Stateless SDK requests may each require a login. Bound concurrent
	// logins and include queueing in the caller's timeout.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	// Reopen after queueing so an atomic token replacement takes effect.
	token, err := readBitwardenToken(b.tokenFile)
	if err != nil {
		return nil, err
	}
	// The SDK server requires a JSON body even on GET. UUID.String emits
	// only hexadecimal digits and hyphens.
	body := strings.NewReader(`{"id":"` + id.String() + `"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.endpoint, body)
	if err != nil {
		return nil, errors.New("cannot construct Bitwarden SDK request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Warden-Access-Token", token)
	if b.apiURL != "" {
		req.Header.Set("Warden-Api-Url", b.apiURL)
		req.Header.Set("Warden-Identity-Url", b.identityURL)
	}

	resp, err := b.client.Do(req) // #nosec G704 -- fixed path on a validated loopback HTTPS origin, no redirects
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return nil, errors.New("failed to verify Bitwarden SDK server certificate")
		}
		return nil, errors.New("failed to contact Bitwarden SDK server")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		// The helper may include SDK error details in the response. The
		// driver logs provider errors and also returns them to Docker.
		return nil, fmt.Errorf("request to Bitwarden SDK server returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, bitwardenMaxResponse+1))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil || len(data) > bitwardenMaxResponse || !utf8.Valid(data) {
		return nil, errors.New("invalid or oversized Bitwarden SDK response")
	}
	return decodeBitwardenSecret(data, id)
}

func decodeBitwardenSecret(data []byte, id uuid.UUID) ([]byte, error) {
	var record struct {
		ID    string `json:"id"`
		Value string `json:"value"`
	}
	if json.Unmarshal(data, &record) != nil || !strings.EqualFold(record.ID, id.String()) {
		return nil, errors.New("invalid or mismatched Bitwarden secret record")
	}
	// SwarmKit accepts payloads strictly smaller than 500 KiB. The value
	// is opaque, even when it happens to contain a JSON object.
	if len(record.Value) == 0 || len(record.Value) >= 500*1024 {
		return nil, errors.New("expected a Bitwarden secret value of 1 to 511999 bytes")
	}
	return []byte(record.Value), nil
}

func (b *BitwardenProvider) Close() error {
	if b.client != nil {
		b.client.CloseIdleConnections()
	}
	return nil
}
