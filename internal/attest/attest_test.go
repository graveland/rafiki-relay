// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"go.graveland.dev/rafiki-relay/internal/attest/attesttest"
)

const testApp = "TEAM123456.dev.example.app"

func verifier(a *attesttest.Authority) *Verifier {
	return NewWithRoots("TEAM123456", "dev.example.app", a.Roots, time.Now)
}

func refused(t *testing.T, err error, want string) {
	t.Helper()
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), want) {
		t.Fatalf("want a refusal with %q, got %v", want, err)
	}
}

// Apple's own sample object, from "Attestation Object Validation Guide". Every check up to the last one
// passes; its signing category is that of a program of the system itself.
func TestAppleSample(t *testing.T) {
	text, err := os.ReadFile("testdata/apple_sample.b64")
	if err != nil {
		t.Fatal(err)
	}
	object, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(text)))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := base64.StdEncoding.DecodeString("zgSY9YSD+7TaDXssY6WlOPVS1K3Lmk+pFhlcSWE+ZV0=")
	v := New("1234567890", "com.example.myapp")
	v.now = func() time.Time { return time.Date(2026, 4, 21, 0, 0, 0, 0, time.UTC) }
	// The sample gives the challenge itself where an app gives the hash of its data.
	_, err = v.attestation(id, object, []byte("example_server_challenge"))
	refused(t, err, "not accepted (1)")

	_, err = v.attestation(id, object, []byte("another challenge"))
	refused(t, err, "other data")
	other := New("1234567890", "com.example.other")
	other.now = v.now
	_, err = other.attestation(id, object, []byte("example_server_challenge"))
	refused(t, err, "another app")
	v.now = time.Now
	_, err = v.attestation(id, object, []byte("example_server_challenge"))
	refused(t, err, "not from Apple")
}

func TestAttestation(t *testing.T) {
	apple := attesttest.NewAuthority(t)
	v := verifier(apple)
	data := []byte("data")
	n := func(n uint32) *uint32 { return &n }
	for name, test := range map[string]struct {
		change func(*attesttest.Device)
		want   string
	}{
		"plain":       {func(*attesttest.Device) {}, ""},
		"testflight":  {func(d *attesttest.Device) { d.Category = n(2) }, ""},
		"enterprise":  {func(d *attesttest.Device) { d.Category = n(5) }, "not accepted (5)"},
		"other app":   {func(d *attesttest.Device) { d.AppID = "TEAM123456.dev.example.other" }, "another app"},
		"other team":  {func(d *attesttest.Device) { d.AppID = "OTHER12345.dev.example.app" }, "another app"},
		"used key":    {func(d *attesttest.Device) { d.Counter = 1 }, "used before"},
		"environment": {func(d *attesttest.Device) { d.AAGUID = make([]byte, 16) }, "environment"},
	} {
		t.Run(name, func(t *testing.T) {
			d := apple.NewDevice(t, testApp)
			test.change(d)
			key, err := v.Attestation(d.KeyID, d.Attest(t, data), data)
			if test.want != "" {
				refused(t, err, test.want)
				return
			}
			if err != nil || key.Environment != Production {
				t.Fatalf("got %v, %v", key.Environment, err)
			}
		})
	}
	d := apple.NewDevice(t, testApp)
	d.AAGUID = []byte("appattestdevelop")
	if key, err := v.Attestation(d.KeyID, d.Attest(t, data), data); err != nil || key.Environment != Development {
		t.Fatalf("got %v, %v", key.Environment, err)
	}
	_, err := v.Attestation(d.KeyID, d.Attest(t, data), []byte("other"))
	refused(t, err, "other data")
	_, err = v.Attestation(apple.NewDevice(t, testApp).KeyID, d.Attest(t, data), data)
	refused(t, err, "another key")
	_, err = v.Attestation(d.KeyID, attesttest.NewAuthority(t).NewDevice(t, testApp).Attest(t, data), data)
	refused(t, err, "not from Apple")
	for _, junk := range [][]byte{nil, {0xa0}, []byte("junk")} {
		_, err = v.Attestation(d.KeyID, junk, data)
		refused(t, err, "")
	}
}

func TestAssertion(t *testing.T) {
	apple := attesttest.NewAuthority(t)
	v := verifier(apple)
	d := apple.NewDevice(t, testApp)
	key, err := v.Attestation(d.KeyID, d.Attest(t, []byte("a")), []byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	for want := uint32(1); want < 3; want++ {
		if got, err := v.Assertion(key.Public, d.Assert(t, []byte("b")), []byte("b")); err != nil || got != want {
			t.Fatalf("got %d, %v", got, err)
		}
	}
	_, err = v.Assertion(key.Public, d.Assert(t, []byte("b")), []byte("c"))
	refused(t, err, "signature")
	_, err = v.Assertion(key.Public, apple.NewDevice(t, testApp).Assert(t, []byte("b")), []byte("b"))
	refused(t, err, "signature")
	d.AppID = "TEAM123456.dev.example.other"
	_, err = v.Assertion(key.Public, d.Assert(t, []byte("b")), []byte("b"))
	refused(t, err, "another app")
}
