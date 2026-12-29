// Package bitwarden handles Secrets Manager lookups independently of the native SDK.
package bitwarden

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

	"github.com/google/uuid"
)

const maxConcurrent = 4

// Client is the subset of Bitwarden operations needed for a single lookup.
type Client interface {
	AccessTokenLogin(token string, stateFile *string) error
	Get(id string) (*Secret, error)
	Close()
}

type Secret struct {
	ID, Value string
}

type ClientFactory func(apiURL, identityURL *string) (Client, error)

// Reader creates a fresh client per lookup. Clients and decrypted secrets
// are never shared across requests or token replacements.
type Reader struct {
	tokenFile   string
	apiURL      string
	identityURL string
	slots       chan struct{}
	newClient   ClientFactory
}

func NewReader(config map[string]string, newClient ClientFactory) (*Reader, error) {
	api := config["BITWARDEN_API_URL"]
	identity := config["BITWARDEN_IDENTITY_URL"]
	if (api == "") != (identity == "") {
		return nil, errors.New("BITWARDEN_API_URL and BITWARDEN_IDENTITY_URL must be configured together")
	}
	if api == "" {
		api, identity = "https://api.bitwarden.com", "https://identity.bitwarden.com"
	}
	if !validURL(api) || !validURL(identity) {
		return nil, errors.New("both Bitwarden API and identity URLs must use HTTPS without credentials, queries or fragments")
	}

	tokenFile := config["BITWARDEN_ACCESS_TOKEN_FILE"]
	if _, err := readToken(tokenFile); err != nil {
		return nil, err
	}
	return &Reader{
		tokenFile:   tokenFile,
		apiURL:      strings.TrimRight(api, "/"),
		identityURL: strings.TrimRight(identity, "/"),
		slots:       make(chan struct{}, maxConcurrent),
		newClient:   newClient,
	}, nil
}

func validURL(raw string) bool {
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

func readToken(path string) (string, error) {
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

func (b *Reader) GetSecret(ctx context.Context, secretID string) ([]byte, error) {
	id, err := uuid.Parse(secretID)
	if err != nil || len(secretID) != 36 || id == uuid.Nil {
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

func (b *Reader) readSecret(ctx context.Context, id string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	token, err := readToken(b.tokenFile)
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
	record, err := client.Get(id)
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
