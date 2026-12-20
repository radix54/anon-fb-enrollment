// Package migrations embeds enrollment-service's SQL migrations, which the
// service applies to the enrollment schema when it starts.
package migrations

import "embed"

// Files holds the NNNN_name.up.sql files.
//
//go:embed *.up.sql
var Files embed.FS
