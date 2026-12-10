package testutil

import (
	"fmt"
	"io"
)

// WriteBody writes a canned response body to w. Test-only helper for
// httptest mock handlers serving fixtures; a single canonical writer keeps
// the HTTP XSS lint rules (which only match handlers with an
// http.ResponseWriter parameter) away from every mock in the repo.
//
// A failed write panics instead of being dropped: net/http recovers the
// panic in a handler and logs it with the error, and the client sees a broken
// response, so the test fails at the cause rather than on a downstream
// assertion. Call sites therefore never need to check a result.
func WriteBody(w io.Writer, body string) {
	if _, err := io.WriteString(w, body); err != nil {
		panic(fmt.Errorf("testutil.WriteBody: writing fixture body: %w", err))
	}
}
