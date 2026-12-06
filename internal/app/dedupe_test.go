package app

import "testing"

// Every crypto site of the cryptoapp fixture is one finding, reported once:
// several signatures matching one line must not multiply findings, and no site
// may be lost to another match in the same file. The sites are the markers in
// testdata/fixtures/cryptoapp (each language lane edits its own file's markers).
func TestApp_ScanSource_OneFindingPerAlgorithmSite(t *testing.T) {
	checkFixtureMarks(t, fixture)
}
