package app

import "testing"

const jvmFixture = "../../testdata/fixtures/jvmcrypto"

// Every marked site of the JVM fixture is reported once, vulnerable or safe,
// with the asserted scope and heuristic flags, and nothing else is vulnerable.
func TestApp_ScanSource_JVMCryptoEverySite(t *testing.T) {
	checkFixtureMarks(t, jvmFixture)
}
