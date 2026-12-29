//go:build bitwarden && cgo

package providers

import (
	"context"

	sdk "github.com/bitwarden/sdk-go/v2"
	"github.com/docker/go-plugins-helpers/secrets"

	"github.com/sciops-org/swarm-external-secrets/internal/bitwarden"
)

const (
	bitwardenEnabled = true
	bitwardenIDLabel = "bitwarden_secret_id"
)

type BitwardenProvider struct {
	reader *bitwarden.Reader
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
	reader, err := bitwarden.NewReader(config, newBitwardenClient)
	if err != nil {
		return err
	}
	b.reader = reader
	return nil
}

func (b *BitwardenProvider) GetSecret(ctx context.Context, info *SecretInfo) ([]byte, error) {
	return b.reader.GetSecret(ctx, info.SecretPath)
}

type bitwardenSDKClient struct {
	sdk.BitwardenClientInterface
}

func newBitwardenClient(apiURL, identityURL *string) (bitwarden.Client, error) {
	client, err := sdk.NewBitwardenClient(apiURL, identityURL)
	if err != nil {
		return nil, err
	}
	return bitwardenSDKClient{client}, nil
}

func (c bitwardenSDKClient) Get(id string) (*bitwarden.Secret, error) {
	record, err := c.Secrets().Get(id)
	if err != nil || record == nil {
		return nil, err
	}
	return &bitwarden.Secret{ID: record.ID, Value: record.Value}, nil
}
