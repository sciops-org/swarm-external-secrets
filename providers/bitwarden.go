//go:build bitwarden && cgo

package providers

import (
	"context"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	sdk "github.com/bitwarden/sdk-go/v2"
	"github.com/docker/go-plugins-helpers/secrets"
	"github.com/google/uuid"
)

const (
	bitwardenEnabled       = true
	bitwardenIDLabel       = "bitwarden_secret_id"
	bitwardenMaxConcurrent = 4
)

// BitwardenProvider uses a fresh native SDK client per lookup. Clients and
// decrypted secrets are never shared across requests or token replacements.
type BitwardenProvider struct {
	tokenFile   string
	apiURL      string
	identityURL string
	slots       chan struct{}
	newClient   func(*string, *string) (sdk.BitwardenClientInterface, error)
}

func newBitwardenProvider() (SecretsProvider, error) {
	return &BitwardenProvider{}, nil
}

func (b *BitwardenProvider) GetProviderName() string     { return "bitwarden" }
func (b *BitwardenProvider) GetSecretFieldLabel() string { return bitwardenIDLabel }
func (b *BitwardenProvider) SupportsRotation() bool      { return false }
func (b *BitwardenProvider) Close() error                { return nil }

func (b *BitwardenProvider) BuildSecretPath(req secrets.Request) string {
	return req.SecretLabels[bitwardenIDLabel]
}

func (b *BitwardenProvider) Initialize(config map[string]string) error {
	api := config["BITWARDEN_API_URL"]
	identity := config["BITWARDEN_IDENTITY_URL"]
	if (api == "") != (identity == "") {
		return errors.New("BITWARDEN_API_URL and BITWARDEN_IDENTITY_URL must be configured together")
	}
	if api == "" {
		api, identity = "https://api.bitwarden.com", "https://identity.bitwarden.com"
	}
	if !validBitwardenURL(api) || !validBitwardenURL(identity) {
		return errors.New("both Bitwarden API and identity URLs must use HTTPS without credentials, queries or fragments")
	}

	tokenFile := config["BITWARDEN_ACCESS_TOKEN_FILE"]
	if _, err := readBitwardenToken(tokenFile); err != nil {
		return err
	}
	b.tokenFile = tokenFile
	b.apiURL = strings.TrimRight(api, "/")
	b.identityURL = strings.TrimRight(identity, "/")
	b.slots = make(chan struct{}, bitwardenMaxConcurrent)
	b.newClient = sdk.NewBitwardenClient
	return nil
}

func validBitwardenURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(raw, "?# \\") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		return err == nil && port != 0
	}
	return true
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

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	select {
	case b.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	// SDK calls do not accept a context. On timeout the caller can leave,
	// but the worker owns the client and slot until the native call returns.
	type result struct {
		value []byte
		err   error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-b.slots }()
		value, err := b.readSecret(ctx, id.String())
		done <- result{value, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return r.value, r.err
	}
}

func (b *BitwardenProvider) readSecret(ctx context.Context, id string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	token, err := readBitwardenToken(b.tokenFile)
	if err != nil {
		return nil, err
	}
	// Driver errors reach both logs and Docker. Never propagate SDK messages
	// containing upstream response bodies or credential details.
	client, err := b.newClient(&b.apiURL, &b.identityURL)
	if err != nil {
		return nil, errors.New("failed to initialize Bitwarden SDK")
	}
	defer client.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := client.AccessTokenLogin(token, nil); err != nil {
		return nil, errors.New("failed to authenticate with Bitwarden Secrets Manager")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	record, err := client.Secrets().Get(id)
	if err != nil {
		return nil, errors.New("failed to read Bitwarden secret")
	}
	if record == nil || !strings.EqualFold(record.ID, id) {
		return nil, errors.New("invalid or mismatched Bitwarden secret record")
	}
	// SwarmKit accepts payloads strictly smaller than 500 KiB. The value
	// is opaque, even when it happens to contain a JSON object.
	if len(record.Value) == 0 || len(record.Value) >= 500*1024 {
		return nil, errors.New("expected a Bitwarden secret value of 1 to 511999 bytes")
	}
	return []byte(record.Value), nil
}
