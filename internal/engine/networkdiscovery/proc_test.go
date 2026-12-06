package networkdiscovery

import (
	"errors"
	"testing"
)

func TestNmapBinary_NotFound(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	_, err := nmapBinary()
	if !errors.Is(err, ErrNmapNotFound) {
		t.Fatalf("want ErrNmapNotFound, got %v", err)
	}
}
