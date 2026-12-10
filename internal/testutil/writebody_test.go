package testutil

import (
	"errors"
	"strings"
	"testing"
)

func TestWriteBody(t *testing.T) {
	const body = `{"errorCode":0,"result":"success"}`
	var buf strings.Builder
	WriteBody(&buf, body)
	if got := buf.String(); got != body {
		t.Fatalf("body = %q, want %q", got, body)
	}
}

func TestWriteBodyEmpty(t *testing.T) {
	var buf strings.Builder
	WriteBody(&buf, "")
	if buf.Len() != 0 {
		t.Fatalf("buffer not empty after writing zero-length body")
	}
}

type failingWriter struct{ err error }

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

func TestWriteBodyPanicsOnWriteFailure(t *testing.T) {
	cause := errors.New("connection reset")
	defer func() {
		r := recover()
		err, ok := r.(error)
		if !ok || !errors.Is(err, cause) || !strings.Contains(err.Error(), "WriteBody") {
			t.Fatalf("recovered %v, want an error wrapping %v that names WriteBody", r, cause)
		}
	}()
	WriteBody(failingWriter{err: cause}, "body")
	t.Fatal("a failed write must not be silently dropped")
}
