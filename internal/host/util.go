// SPDX-License-Identifier: GPL-3.0-only
package host

import (
	"bytes"
	"io"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }
