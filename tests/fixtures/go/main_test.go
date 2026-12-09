package main

import (
	"crypto/sha1"
	"testing"
)

// The digest a test expects is computed, not protected.
func TestLegacy(t *testing.T) {
	want := sha1.Sum([]byte("abc"))
	_ = want
}
