package main

import (
	"net/http"
	"net/http/httptest"
)

func doGet(h http.Handler, path string) int {
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
	return rr.Code
}
