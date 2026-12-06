// Package mirasec holds repository-root assets that ship inside the binary.
package mirasec

import "embed"

// AgentSkills holds the canonical Agent Skills (open SKILL.md format) under
// .agents/skills. `mirasec setup` copies them into each harness's skills directory.
//
//go:embed .agents/skills
var AgentSkills embed.FS
