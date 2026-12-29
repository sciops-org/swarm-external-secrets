//go:build !bitwarden || !cgo

package providers

import (
	"slices"
	"strings"
	"testing"
)

func TestBitwardenDisabled(t *testing.T) {
	if slices.Contains(GetSupportedProviders(), "bitwarden") {
		t.Fatal("Bitwarden advertised without SDK support")
	}
	provider, err := CreateProvider("bitwarden")
	if provider != nil || err == nil || !strings.Contains(err.Error(), "BITWARDEN=true") {
		t.Fatal("expected Bitwarden build instructions")
	}
}
