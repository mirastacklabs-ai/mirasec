package scanner

import "testing"

func TestScope(t *testing.T) {
	cases := []struct{ path, want string }{
		// postgres
		{"src/test/ssl/t/001_ssltests.pl", "test"},
		{"src/backend/libpq/be-secure-openssl.c", "main"},
		{"contrib/pgcrypto/pgp-pubkey.c", "main"},
		// valkey
		{"deps/libvalkey/src/ssl.c", "vendored"},
		{"src/unit/test_x.c", "test"},
		{"src/tls.c", "main"},
		{"tests/unit/tls.tcl", "test"},
		// grpc
		{"third_party/x/y.c", "vendored"},
		{"examples/cpp/helloworld/main.cc", "test"},
		{"src/core/tsi/ssl_transport_security.cc", "main"},
		// rustls
		{"rustls-test/src/lib.rs", "test"},
		{"rustls-fuzzing-provider/src/lib.rs", "test"},
		{"connect-tests/src/main.rs", "test"},
		{"rustls/src/msgs/handshake_test.rs", "test"},
		{"rustls-post-quantum/src/lib.rs", "main"},
		{"rustls/src/server/test.rs", "test"},
		{"rustls/src/client/test.rs", "test"},
		{"rustls-aws-lc-rs/src/hpke/tests.rs", "test"},
		{"rustls/src/latest.rs", "main"},
		{"rustls/src/webpki/anchors.rs", "main"},
		// certbot
		{"certbot/src/certbot/_internal/tests/x.py", "test"},
		{"certbot-ci/src/x.py", "test"},
		{"certbot/src/certbot/crypto_util.py", "main"},
		// kafka
		{"clients/src/testFixtures/java/X.java", "test"},
		{"jmh-benchmarks/src/main/java/X.java", "test"},
		{"clients/src/main/java/org/apache/X.java", "main"},
		{"clients/src/test/java/org/apache/X.java", "test"},
		{"clients/src/main/java/FooTest.java", "test"},
		{"core/src/main/scala/FooSpec.scala", "test"},
		{"core/src/main/scala/FooSuite.scala", "test"},
		// smallstep
		{"acme/challenge.go", "main"},
		{"acme/x_test.go", "test"},
		{"a/test-common/b.go", "test"},
		{"vendor/test/x.go", "vendored"},
		// node, python, c++ basenames
		{"lib/x.test.js", "test"},
		{"lib/x.spec.ts", "test"},
		{"lib/x.tests.js", "test"},
		{"pkg/conftest.py", "test"},
		{"pkg/test_x.py", "test"},
		{"pkg/x_test.py", "test"},
		{"pkg/x_tests.rs", "test"},
		{"src/a_unittest.cc", "test"},
		{"src/FooTest.kt", "test"},
		{"lib/index.js", "main"},
		// dir rules
		{"node_modules/a/b.js", "vendored"},
		{"a/External/b.c", "vendored"},
		{"a/__tests__/b.js", "test"},
		{"a/Mocks/b.js", "test"},
		{"a/bogo/b.go", "test"},
		{"a/ci/b.go", "test"},
		{"a/my-benches/b.rs", "test"},
		{"a/some_samples/b.rs", "test"},
		{"a/testdata/b.go", "test"},
		{"a/latest/b.go", "main"},
		{"a/contest/b.go", "main"},
		{"deps/test/x.c", "vendored"}, // vendored wins
		// R6: dot separators, *Test(s) suffix with case boundary, C#/Ruby basenames, snippets
		{"src/Foo.Tests/A.cs", "test"},
		{"src/Foo.UnitTests/A.cs", "test"},
		{"src/Foo.IntegrationTests/A.cs", "test"},
		{"Tests/FuzzTests/A.swift", "test"},
		{"Sources/FuzzTests/A.swift", "test"},
		{"Tests/JWTKitTests/A.swift", "test"},
		{"src/UnitTest/A.cs", "test"},
		{"src/Foo.Core/A.cs", "main"},
		{"a/attest/b.go", "main"},
		{"a/Attest/b.go", "main"},
		{"a/latest/b.go", "main"},
		{"a/Contest/b.go", "main"},
		// R11: when in doubt, main
		{"src/Foo/KeyTests.cs", "main"},
		{"src/ConnectivityTest.cs", "main"},
		{"src/SpeedTest.cs", "main"},
		{"src/Foo/Latest.cs", "main"},
		{"lib/x_spec.rb", "main"},
		{"lib/x_test.rb", "main"},
		{"lib/test_x.rb", "main"},
		{"app/models/test_result.rb", "main"},
		{"app/models/ab_test.rb", "main"},
		{"app/openapi_spec.rb", "main"},
		{"spec/x_spec.rb", "test"},
		{"test/x_test.rb", "test"},
		{"src/UnitTests/A.cs", "test"},
		{"src/IntegrationTest/A.cs", "test"},
		{"src/BackTest/A.py", "main"},
		{"src/SpeedTest/A.py", "main"},
		{"src/PenTest/A.py", "main"},
		{"src/LoadTest/A.py", "main"},
		{"app/Testimonials/a.py", "main"},
		{"app/Testament/a.py", "main"},
		{"tools/testssl/a.py", "main"},
		{"a/testsuite/b.py", "test"},
		{"a/testcases/b.py", "test"},
		{"Snippets/A.swift", "test"},
		{"snippets/A.swift", "test"},
		{"app/snippets/a.rb", "main"},
		{"scripts/gen.swift", "main"},
		{"x.go", "main"},
		{"test.go", "main"}, // basename only: no dir segment, no basename pattern
	}
	for _, c := range cases {
		if got := Scope(c.path); got != c.want {
			t.Errorf("Scope(%q) = %q, want %q", c.path, got, c.want)
		}
	}
}

func TestScopeAt(t *testing.T) {
	src := "pub fn a() {}\n\n#[cfg(test)]\n\nmod tests {\n    fn t() {}\n}\n"
	inMod := len(src) - 10
	if got := ScopeAt("rustls/src/a.rs", "rust", src, 3); got != "main" {
		t.Errorf("before cfg(test) = %q", got)
	}
	if got := ScopeAt("rustls/src/a.rs", "rust", src, inMod); got != "test" {
		t.Errorf("inside test mod = %q", got)
	}
	if got := ScopeAt("rustls/src/a.rs", "go", src, inMod); got != "main" {
		t.Errorf("non-rust = %q", got)
	}
	// #[cfg(test)] on a non-mod item does not start the test region
	src2 := "#[cfg(test)]\nuse foo::bar;\nfn real() {}\n"
	if got := ScopeAt("a.rs", "rust", src2, len(src2)-3); got != "main" {
		t.Errorf("cfg(test) use = %q", got)
	}
	// path scope wins
	if got := ScopeAt("tests/a.rs", "rust", "fn a(){}", 2); got != "test" {
		t.Errorf("path test = %q", got)
	}
	if got := ScopeAt("vendor/a.rs", "rust", src, inMod); got != "vendored" {
		t.Errorf("vendored = %q", got)
	}
	// offset out of range does not panic
	if got := ScopeAt("a.rs", "rust", src, 10000); got != "test" {
		t.Errorf("offset beyond end = %q", got)
	}
}
