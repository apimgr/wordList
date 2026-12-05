package emailtemplates

import "embed"

// FS contains the built-in notification templates.
//
//go:embed *.txt
var FS embed.FS
