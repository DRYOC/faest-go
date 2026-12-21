// Package test has the helpers shared by the tests.
package test

import (
	"compress/gzip"
	"io"
	"os"
	"testing"
)

// ReportError fails the test, showing the value obtained, the value wanted
// and the inputs that led to them.
func ReportError(t testing.TB, got, want interface{}, inputs ...interface{}) {
	t.Helper()
	t.Fatalf("inputs: %v\ngot:  %v\nwant: %v", inputs, got, want)
}

// CheckNoErr fails the test if err is an error.
func CheckNoErr(t testing.TB, err error, msg string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v: %v", msg, err)
	}
}

// CheckIsErr fails the test if err is not an error.
func CheckIsErr(t testing.TB, err error, msg string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%v: no error", msg)
	}
}

// ReadGzip returns the uncompressed content of a gzip file.
func ReadGzip(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}
