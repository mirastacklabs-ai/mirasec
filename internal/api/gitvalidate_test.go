package api

import (
	"net/http"
	"net/http/httptest"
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
