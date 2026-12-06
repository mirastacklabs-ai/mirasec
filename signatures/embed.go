// Package signatures embeds the detection rules and quantum policy shipped with mirasec.
package signatures

import "embed"

// FS holds the codescan, endpointscan and standards signature files.
//
//go:embed codescan endpointscan standards
var FS embed.FS
