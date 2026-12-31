package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The settings that the guides show are settings that this version takes: a
// name that does not exist is refused (Parse), and what makes up a whole node
// is valid.
func TestGuideSettings(t *testing.T) {
	whole := map[string]int{"THREE-SITES.md": 1}
	others := map[string]bool{"OPEN5GS.md": true, "VECTORCORE.md": true, "HYPERION.md": true} // have those of other programs too
	files, err := filepath.Glob("../../docs/*.md")
	if err != nil || len(files) == 0 {
		t.Fatalf("no guides: %v", err)
	}
	shown := 0
	for _, f := range files {
		name := filepath.Base(f)
		if others[name] {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, block := range yamlBlocks(string(b)) {
			shown++
			c, err := Parse([]byte(block))
			if err != nil {
				t.Errorf("%s: %v in\n%s", name, err, block)
				continue
			}
			if whole[name] > 0 {
				whole[name]--
				if err := c.Validate(); err != nil {
					t.Errorf("%s: %v in\n%s", name, err, block)
				}
			}
		}
	}
	for name, left := range whole {
		if left > 0 {
			t.Errorf("%s shows no whole node", name)
		}
	}
	if shown < 5 {
		t.Errorf("only %d examples found", shown)
	}
}

// yamlBlocks are the examples of a guide, without the indent that one inside a
// list has.
func yamlBlocks(guide string) (out []string) {
	var block []string
	indent, in := "", false
	for line := range strings.SplitSeq(guide, "\n") {
		text := strings.TrimLeft(line, " ")
		switch {
		case !in && text == "```yaml":
			in, block, indent = true, nil, line[:len(line)-len(text)]
		case in && text == "```":
			in = false
			out = append(out, strings.Join(block, "\n")+"\n")
		case in:
			block = append(block, strings.TrimPrefix(line, indent))
		}
	}
	return out
}
