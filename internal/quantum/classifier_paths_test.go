package quantum

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadPolicyFromPaths_FallbackToDefault_Paths(t *testing.T) {
	tmp := t.TempDir()
	// first path does not exist
	p1 := filepath.Join(tmp, "nope.yaml")
	// second path empty
	pol := LoadPolicyFromPaths([]string{p1, ""})
	// should return default policy
	require.Len(t, pol.Mappings, 2)
	require.Contains(t, pol.Defaults.PolicyRefs, "NIST-FIPS-203")
}
