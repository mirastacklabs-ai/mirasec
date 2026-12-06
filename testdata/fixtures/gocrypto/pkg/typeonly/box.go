package typeonly

import "example.com/other/box"

// An unrelated box package: no nacl import, so no finding.
func seal() {
	_ = box.Seal(nil, nil, nil, nil)
}
