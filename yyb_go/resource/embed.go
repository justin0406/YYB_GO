// Package resource embeds the HTML templates into the binary. Serving pages
// from the executable means an image upgrade takes effect immediately and a
// stale data volume can never shadow a fixed template.
package resource

import "embed"

//go:embed templates/*.html
var Templates embed.FS
