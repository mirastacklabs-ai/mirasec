package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestValidateGitURL(t *testing.T) {
	good := []string{"https://github.com/a/b.git", "ssh://git@github.com/a/b.git", "git@github.com:a/b.git"}
	bad := []string{"/etc", "../x", "relative/dir", "file:///x", "git://h/x", "http://h/x", "", "-oProxyCommand=x", "ext::sh -c id", "C:\\x"}
	for _, g := range good {
		if !validGitURL(g) {
			t.Errorf("%q rejected", g)
		}
	}
	for _, g := range bad {
		if validGitURL(g) {
			t.Errorf("%q accepted", g)
		}
	}
}

func TestScanHandler_RejectsNonRemoteGitURL(t *testing.T) {
	h := MakeScanHandler(nil) // never reaches the manager for rejected input
	for _, body := range []string{
		`{"gitUrl":"/etc","projectIdentifier":"p"}`,
		`{"gitUrl":"file:///x","projectIdentifier":"p"}`,
		`{"gitUrl":"relative/dir","projectIdentifier":"p"}`,
		`{"gitUrl":"http://h/x.git","projectIdentifier":"p"}`,
		`{"gitUrl":"git://h/x.git","projectIdentifier":"p"}`,
		`{"gitUrl":"/etc","path":"/etc","projectIdentifier":"p"}`,
		`{"path":"/etc","projectIdentifier":"p"}`,
	} {
		rr := httptest.NewRecorder()
		h(rr, httptest.NewRequest(http.MethodPost, "/api/v1/scan", strings.NewReader(body)))
		if rr.Code != 400 {
			t.Errorf("%s -> %d", body, rr.Code)
		}
	}
}

func TestValidateGitURL_RejectsUserinfo(t *testing.T) {
	for _, g := range []string{"https://user:token@github.com/a/b.git", "https://token@github.com/a/b.git", "ssh://user:pw@host/a/b.git"} {
		if validGitURL(g) {
			t.Errorf("%q accepted", g)
		}
	}
}

func TestScanHandler_RejectsBadBranch(t *testing.T) {
	h := MakeScanHandler(nil)
	for _, br := range []string{"../../x", "a..b", "-x", "a b", "x.lock", "a@{b"} {
		body := `{"gitUrl":"https://h/x.git","projectIdentifier":"p","branch":"` + br + `"}`
		rr := httptest.NewRecorder()
		h(rr, httptest.NewRequest(http.MethodPost, "/api/v1/scan", strings.NewReader(body)))
		if rr.Code != 400 {
			t.Errorf("branch %q -> %d", br, rr.Code)
		}
	}
}

func fakeResolver(m map[string][]string) func(ctx context.Context, host string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		ips, ok := m[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		var out []netip.Addr
		for _, s := range ips {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
}

func TestGitPolicy_RestrictedRejectsPrivateAndSSH(t *testing.T) {
	p := GitPolicy{Restrict: true, Resolve: fakeResolver(map[string][]string{
		"git.example.com": {"93.184.216.34"},
		"mixed.example":   {"93.184.216.34", "10.0.0.5"},
		"internal.corp":   {"10.1.2.3"},
		"meta.example":    {"169.254.169.254"},
		"v6.example":      {"2606:4700::1"},
		"ula.example":     {"fd00::1"},
		"mapped.example":  {"::ffff:127.0.0.1"},
		"cgnat.example":   {"100.64.0.1"},
	})}
	ctx := context.Background()
	for _, u := range []string{"https://git.example.com/a/b.git", "https://v6.example/a/b.git", "https://93.184.216.34/a/b.git"} {
		if err := p.Check(ctx, u); err != nil {
			t.Errorf("%q rejected: %v", u, err)
		}
	}
	for _, u := range []string{
		"https://mixed.example/a/b.git", "https://internal.corp/a/b.git", "https://meta.example/a/b.git",
		"https://ula.example/a/b.git", "https://mapped.example/a/b.git", "https://cgnat.example/a/b.git",
		"https://127.0.0.1/a/b.git", "https://[::1]/a/b.git", "https://10.0.0.1:8443/a/b.git", "https://169.254.169.254/x.git",
		"https://unresolvable.example/a/b.git",
		"ssh://git@git.example.com/a/b.git", "git@git.example.com:a/b.git",
	} {
		if err := p.Check(ctx, u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestGitPolicy_UnrestrictedKeepsTodaysBehaviour(t *testing.T) {
	p := GitPolicy{Resolve: func(context.Context, string) ([]netip.Addr, error) {
		t.Fatal("resolver must not run when unrestricted")
		return nil, nil
	}}
	for _, u := range []string{"https://127.0.0.1/a.git", "ssh://git@10.0.0.1/a.git", "git@localhost:a/b.git"} {
		if err := p.Check(context.Background(), u); err != nil {
			t.Errorf("%q rejected: %v", u, err)
		}
	}
}

func TestScanHandler_RestrictedPolicyReturns400(t *testing.T) {
	p := GitPolicy{Restrict: true, Resolve: fakeResolver(map[string][]string{"internal.corp": {"10.1.2.3"}})}
	h := MakeScanHandlerWithPolicy(nil, p) // rejected before the manager
	for _, g := range []string{"https://internal.corp/a.git", "ssh://git@internal.corp/a.git", "git@internal.corp:a.git"} {
		body := `{"gitUrl":"` + g + `","projectIdentifier":"p"}`
		rr := httptest.NewRecorder()
		h(rr, httptest.NewRequest(http.MethodPost, "/api/v1/scan", strings.NewReader(body)))
		if rr.Code != 400 {
			t.Errorf("%s -> %d", g, rr.Code)
		}
	}
}
