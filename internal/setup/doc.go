// Package setup implements `mirasec setup`: it registers the mirasec MCP server
// in an AI coding harness's config file and installs the embedded Agent Skills.
//
// The commands edit files the user owns, so every write follows the same rules:
// strict JSON and TOML only (JSONC and YAML are never edited; the caller gets a
// snippet to paste), every key and its order is preserved, the file is backed up
// first (a backup is never overwritten), writes are atomic (temp file + rename,
// symlinks followed so a dotfile link survives), nothing is ever deleted, and
// identical content is never rewritten.
package setup
