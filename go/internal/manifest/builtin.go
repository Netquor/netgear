package manifest

import _ "embed"

// builtinJSON is the manifest shipped with the binary. It is also the file
// published at DefaultURL, so a fresh checkout and a release agree.
//
//go:embed manifest.json
var builtinJSON []byte

// Builtin returns the bundled manifest. The bytes are shared and must not be
// modified by callers.
func Builtin() []byte {
	return builtinJSON
}
