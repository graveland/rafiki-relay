// SPDX-License-Identifier: Apache-2.0

// Package attesttest stands in for Apple and for a phone in tests.
package attesttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Authority issues certificates the way Apple's attestation service does.
type Authority struct {
	Roots *x509.CertPool
	inter *x509.Certificate
	key   *ecdsa.PrivateKey
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func issue(t testing.TB, c, parent *x509.Certificate, pub *ecdsa.PublicKey, by *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	c.SerialNumber = big.NewInt(time.Now().UnixNano())
	c.NotBefore, c.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, c, parent, pub, by)
	if err != nil {
		t.Fatal(err)
	}
	out, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// NewAuthority returns a root with one intermediate.
func NewAuthority(t testing.TB) *Authority {
	t.Helper()
	ca := func(name string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	rootKey, interKey := newKey(t), newKey(t)
	root := ca("test root")
	root = issue(t, root, root, &rootKey.PublicKey, rootKey)
	a := &Authority{Roots: x509.NewCertPool(), key: interKey}
	a.inter = issue(t, ca("test intermediate"), root, &interKey.PublicKey, rootKey)
	a.Roots.AddCert(root)
	return a
}

// Device is a phone with one attested key.
type Device struct {
	KeyID   []byte
	Counter uint32

	// What the device claims; tests change these to make a bad attestation.
	AppID    string
	AAGUID   []byte
	Category *uint32

	authority *Authority
	key       *ecdsa.PrivateKey
}

// NewDevice returns a phone that runs the production build of the app.
func (a *Authority) NewDevice(t testing.TB, appID string) *Device {
	t.Helper()
	d := &Device{AppID: appID, AAGUID: append([]byte("appattest"), make([]byte, 7)...), authority: a, key: newKey(t)}
	point, err := d.key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	id := sha256.Sum256(point)
	d.KeyID = id[:]
	return d
}

func (d *Device) authData(t testing.TB, attested bool) []byte {
	t.Helper()
	app := sha256.Sum256([]byte(d.AppID))
	out := append(app[:], 0x40)
	out = binary.BigEndian.AppendUint32(out, d.Counter)
	if !attested {
		return out
	}
	out = append(out, d.AAGUID...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(d.KeyID)))
	out = append(out, d.KeyID...)
	out = append(out, encode(t, map[int]int{1: 2})...)
	if d.Category != nil {
		out = append(out, encode(t, map[string][]byte{"apple_validation_category_01": binary.LittleEndian.AppendUint32(nil, *d.Category)})...)
	}
	return out
}

func encode(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func nonce(authData, data []byte) []byte {
	hash := sha256.Sum256(data)
	sum := sha256.Sum256(append(append([]byte{}, authData...), hash[:]...))
	return sum[:]
}

// Attest returns an attestation object over data.
func (d *Device) Attest(t testing.TB, data []byte) []byte {
	t.Helper()
	authData := d.authData(t, true)
	ext, err := asn1.Marshal(struct {
		Nonce []byte `asn1:"tag:1,explicit"`
	}{nonce(authData, data)})
	if err != nil {
		t.Fatal(err)
	}
	leaf := issue(t, &x509.Certificate{
		Subject:         pkix.Name{CommonName: "device"},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}, Value: ext}},
	}, d.authority.inter, &d.key.PublicKey, d.authority.key)
	return encode(t, map[string]any{
		"fmt":      "apple-appattest",
		"attStmt":  map[string]any{"x5c": [][]byte{leaf.Raw, d.authority.inter.Raw}, "receipt": []byte{}},
		"authData": authData,
	})
}

// Assert signs data with the attested key and raises the counter.
func (d *Device) Assert(t testing.TB, data []byte) []byte {
	t.Helper()
	d.Counter++
	authData := d.authData(t, false)
	digest := sha256.Sum256(nonce(authData, data))
	signature, err := ecdsa.SignASN1(rand.Reader, d.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return encode(t, map[string]any{"signature": signature, "authenticatorData": authData})
}
