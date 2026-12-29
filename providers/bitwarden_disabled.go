//go:build !bitwarden || !cgo

package providers

import "errors"

const bitwardenEnabled = false

func newBitwardenProvider() (SecretsProvider, error) {
	return nil, errors.New("build the plugin with --build-arg BITWARDEN=true to enable Bitwarden (CGO_ENABLED=1 and -tags bitwarden)")
}
