package mirasec

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

var skillName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func TestAgentSkills_NameMatchesDirectory(t *testing.T) {
	sub, err := fs.Sub(AgentSkills, ".agents/skills")
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := fs.ReadDir(sub, ".")
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no embedded skills: %v", err)
	}
	for _, d := range dirs {
		if !skillName.MatchString(d.Name()) {
			t.Errorf("skill dir %q is not kebab-case", d.Name())
		}
		b, err := fs.ReadFile(sub, d.Name()+"/SKILL.md")
		if err != nil {
			t.Errorf("%s: %v", d.Name(), err)
			continue
		}
		// Normalise CRLF so a Windows checkout with autocrlf still parses.
		if !strings.Contains(strings.ReplaceAll(string(b), "\r\n", "\n"), "\nname: "+d.Name()+"\n") {
			t.Errorf("%s/SKILL.md frontmatter name does not equal the directory name", d.Name())
		}
	}
}
