//go:build !(go1.21 && js)

package webui

import "crypto/tls"

// insecureTLS is the client configuration for the switch's self-signed
// certificate. ProSAFE firmware ships a certificate that no CA signs and that
// is regenerated per device, so there is nothing to verify against.
func insecureTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true} //nolint:gosec // self-signed device UI
}
