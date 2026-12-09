package main

import (
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"

	api "github.com/mirastacklabs-ai/mirasec/internal/api"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	gitscan "github.com/mirastacklabs-ai/mirasec/internal/scan/git"
)

// newGuardedHandler wraps the API mux with the CSRF / DNS-rebinding guard for
// a listener bound to addr. extra lists additional allowed Host names.
// The request-time git check uses the App's policy, the same one its clones
// enforce.
func newGuardedHandler(a *app.App, addr string, extra []string) http.Handler {
	return hostGuard(newServeMuxWithPolicy(a, a.GitPolicy()), allowedHostSet(addr, extra))
}

// serveGitPolicy is the git host policy of `serve`: restrictive on a
// non-loopback listen address unless --allow-private-git-hosts or
// server.allow_private_git_hosts is set.
func serveGitPolicy(flagAddr string, allowFlag bool, cfg config.Config) gitscan.Policy {
	return gitPolicyFor(resolveServeAddr(flagAddr, cfg.Server.Port), allowFlag || cfg.Server.AllowPrivateGitHosts)
}

// gitPolicyFor restricts git URLs on a non-loopback bind unless allowPrivate.
func gitPolicyFor(addr string, allowPrivate bool) api.GitPolicy {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return api.GitPolicy{Restrict: !allowPrivate && !isLoopbackHost(host)}
}

// allowedHostSet returns the lower-case host names (no port) a request may
// carry in its Host header. On a loopback bind: localhost, 127.0.0.1 and ::1.
// On any other bind: the bind host itself. --allowed-host entries are added.
func allowedHostSet(addr string, extra []string) map[string]bool {
	set := map[string]bool{}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if isLoopbackHost(host) {
		for _, h := range []string{"localhost", "127.0.0.1", "::1"} {
			set[h] = true
		}
	} else if host != "" {
		set[strings.ToLower(host)] = true
	}
	for _, h := range extra {
		if h = hostName(strings.TrimSpace(h)); h != "" {
			set[h] = true
		}
	}
	return set
}

// hostName strips an optional port, IPv6 brackets and a trailing dot, and
// lower-cases.
func hostName(hostport string) string {
	h := hostport
	if sh, _, err := net.SplitHostPort(hostport); err == nil {
		h = sh
	}
	return strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
}

// hostGuard blocks DNS rebinding (Host not allowed: 421), cross-site requests
// (Origin present but not same-origin with an allowed Host: 403) and
// non-JSON bodies on state-changing methods (415, so a cross-origin
// text/plain form or no-cors fetch can never reach a handler).
func hostGuard(next http.Handler, allowed map[string]bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !allowed[hostName(r.Host)] {
			http.Error(w, "misdirected request: Host not allowed (see --allowed-host)", http.StatusMisdirectedRequest)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) || !allowed[hostName(u.Host)] {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		}
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mt != "application/json" {
				http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
