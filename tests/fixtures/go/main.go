// A service that does a little of everything Go's standard library offers,
// so that each rule of the Go detector has one line to find.
package main

import (
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/tls"
)

// fingerprint is what a key is recognised by. md5.Sum is mentioned here, in a
// comment, and must count for nothing.
func fingerprint(spki []byte) [32]byte {
	return sha256.Sum256(spki)
}

func sky(digest []byte) []byte {
	return sha3.SumSHAKE256(digest, 64)
}

func signToken(key, payload []byte) []byte {
	mac := hmac.New(sha1.New, key)
	mac.Write(payload)
	return mac.Sum(nil)
}

func legacyChecksum(b []byte) [16]byte {
	return md5.Sum(b)
}

func verify(pub ed25519.PublicKey, msg, sig []byte) bool {
	return ed25519.Verify(pub, msg, sig)
}

func verifyECDSA(pub *ecdsa.PublicKey, hash, sig []byte) bool {
	return ecdsa.VerifyASN1(pub, hash, sig)
}

func verifyRSA(pub *rsa.PublicKey, hashed, sig []byte) error {
	return rsa.VerifyPSS(pub, 0, hashed, sig, nil)
}

func seal(key []byte) error {
	_, err := aes.NewCipher(key)
	return err
}

func server() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS10,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}
}
