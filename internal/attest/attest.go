// SPDX-License-Identifier: Apache-2.0

// Package attest checks Apple App Attest: that a request was signed by a key which Apple says was made in
// the Secure Enclave of a genuine device, by the app with a given team and bundle ID.
//
// The steps are those of Apple's "Validating apps that connect to your server".
package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"
)

//go:embed apple_root.pem
var appleRoot []byte

// Environment says which APNs service holds the push tokens of an app build.
type Environment string

const (
	Production  Environment = "production"  // TestFlight and the App Store
	Development Environment = "development" // started from Xcode
)

// ErrInvalid is wrapped by every refusal.
var ErrInvalid = errors.New("invalid proof")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Key is an attested key. ID is what the app calls its key identifier.
type Key struct {
	ID          []byte
	Public      []byte // PKIX
	Environment Environment
}

// Verifier checks proofs for one app.
type Verifier struct {
	appID [32]byte
	roots *x509.CertPool
	now   func() time.Time
}

// New returns a verifier for the app with this team and bundle ID.
func New(teamID, bundleID string) *Verifier {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(appleRoot) {
		panic("attest: the embedded root certificate does not parse")
	}
	return NewWithRoots(teamID, bundleID, roots, time.Now)
}

// NewWithRoots is New with other roots and another clock, for tests.
func NewWithRoots(teamID, bundleID string, roots *x509.CertPool, now func() time.Time) *Verifier {
	return &Verifier{appID: sha256.Sum256([]byte(teamID + "." + bundleID)), roots: roots, now: now}
}

type attestation struct {
	Format    string `cbor:"fmt"`
	Statement struct {
		Certificates [][]byte `cbor:"x5c"`
	} `cbor:"attStmt"`
	AuthData []byte `cbor:"authData"`
}

type assertion struct {
	Signature []byte `cbor:"signature"`
	AuthData  []byte `cbor:"authenticatorData"`
}

var (
	oidNonce        = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 2}
	aaguidProd      = append([]byte("appattest"), make([]byte, 7)...)
	aaguidDev       = []byte("appattestdevelop")
	credentialStart = 32 + 1 + 4 + 16 + 2
)

// The kinds of signature that are accepted when the attestation names one. Older systems do not.
const (
	categoryTestFlight  = 2
	categoryDevelopment = 3
	categoryAppStore    = 4
)

// Attestation checks the attestation object of a new key over data, and returns the key.
func (v *Verifier) Attestation(keyID, object, data []byte) (Key, error) {
	hash := sha256.Sum256(data)
	return v.attestation(keyID, object, hash[:])
}

func (v *Verifier) attestation(keyID, object, clientDataHash []byte) (Key, error) {
	var a attestation
	if err := cbor.Unmarshal(object, &a); err != nil {
		return Key{}, invalid("attestation is not CBOR")
	}
	if a.Format != "apple-appattest" || len(a.Statement.Certificates) < 2 {
		return Key{}, invalid("not an App Attest object")
	}
	leaf, err := v.leaf(a.Statement.Certificates)
	if err != nil {
		return Key{}, err
	}
	nonce := nonce(a.AuthData, clientDataHash)
	if got, err := certifiedNonce(leaf); err != nil {
		return Key{}, err
	} else if subtle.ConstantTimeCompare(got, nonce[:]) != 1 {
		return Key{}, invalid("the certificate was made for other data")
	}
	public, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return Key{}, invalid("not an EC key")
	}
	point, err := public.Bytes()
	if err != nil {
		return Key{}, invalid("unusable public key")
	}
	if sum := sha256.Sum256(point); !bytes.Equal(sum[:], keyID) {
		return Key{}, invalid("the key identifier belongs to another key")
	}
	counter, err := v.authData(a.AuthData)
	if err != nil {
		return Key{}, err
	}
	if counter != 0 {
		return Key{}, invalid("the key was used before")
	}
	environment, err := credential(a.AuthData, keyID)
	if err != nil {
		return Key{}, err
	}
	return Key{ID: keyID, Public: leaf.RawSubjectPublicKeyInfo, Environment: environment}, nil
}

// Assertion checks that data was signed by an attested key, and returns the counter of the signature. The
// caller refuses one that is not above the last counter it saw.
func (v *Verifier) Assertion(publicKey, object, data []byte) (uint32, error) {
	var a assertion
	if err := cbor.Unmarshal(object, &a); err != nil {
		return 0, invalid("assertion is not CBOR")
	}
	parsed, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		return 0, fmt.Errorf("stored public key: %w", err)
	}
	public, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return 0, errors.New("stored public key is not an EC key")
	}
	// The nonce is the signed message, not its digest, so it is hashed once more.
	hash := sha256.Sum256(data)
	nonce := nonce(a.AuthData, hash[:])
	digest := sha256.Sum256(nonce[:])
	if !ecdsa.VerifyASN1(public, digest[:], a.Signature) {
		return 0, invalid("wrong signature")
	}
	return v.authData(a.AuthData)
}

func (v *Verifier) leaf(raw [][]byte) (*x509.Certificate, error) {
	leaf, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return nil, invalid("unreadable certificate")
	}
	between := x509.NewCertPool()
	for _, der := range raw[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, invalid("unreadable certificate")
		}
		between.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots: v.roots, Intermediates: between, CurrentTime: v.now(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, invalid("the certificate is not from Apple: %v", err)
	}
	return leaf, nil
}

func nonce(authData, clientDataHash []byte) [32]byte {
	return sha256.Sum256(append(bytes.Clone(authData), clientDataHash...))
}

func certifiedNonce(leaf *x509.Certificate) ([]byte, error) {
	for _, e := range leaf.Extensions {
		if !e.Id.Equal(oidNonce) {
			continue
		}
		var value struct {
			Nonce []byte `asn1:"tag:1,explicit"`
		}
		if rest, err := asn1.Unmarshal(e.Value, &value); err != nil || len(rest) != 0 {
			return nil, invalid("unreadable nonce")
		}
		return value.Nonce, nil
	}
	return nil, invalid("the certificate has no nonce")
}

// authData checks which app the authenticator data is for, and returns its counter.
func (v *Verifier) authData(d []byte) (uint32, error) {
	if len(d) < 37 {
		return 0, invalid("short authenticator data")
	}
	if subtle.ConstantTimeCompare(d[:32], v.appID[:]) != 1 {
		return 0, invalid("another app")
	}
	return binary.BigEndian.Uint32(d[33:37]), nil
}

func credential(d, keyID []byte) (Environment, error) {
	if len(d) < credentialStart+len(keyID) || int(binary.BigEndian.Uint16(d[53:55])) != len(keyID) ||
		!bytes.Equal(d[credentialStart:credentialStart+len(keyID)], keyID) {
		return "", invalid("the credential belongs to another key")
	}
	if err := category(d[credentialStart+len(keyID):]); err != nil {
		return "", err
	}
	switch aaguid := d[37:53]; {
	case bytes.Equal(aaguid, aaguidProd):
		return Production, nil
	case bytes.Equal(aaguid, aaguidDev):
		return Development, nil
	default:
		return "", invalid("unknown environment")
	}
}

// category checks how the app was signed. rest is the COSE key and, on newer systems, the extensions.
func category(rest []byte) error {
	var key cbor.RawMessage
	rest, err := cbor.UnmarshalFirst(rest, &key)
	if err != nil {
		return invalid("unreadable credential key")
	}
	if len(rest) == 0 {
		return nil
	}
	var extensions map[string]cbor.RawMessage
	if err := cbor.Unmarshal(rest, &extensions); err != nil {
		return invalid("unreadable extensions")
	}
	raw, ok := extensions["apple_validation_category_01"]
	if !ok {
		return nil
	}
	// Apple writes the number as four bytes, the lowest first.
	var b []byte
	if err := cbor.Unmarshal(raw, &b); err != nil || len(b) != 4 {
		return invalid("unreadable validation category")
	}
	n := binary.LittleEndian.Uint32(b)
	switch n {
	case categoryTestFlight, categoryDevelopment, categoryAppStore:
		return nil
	}
	return invalid("the app was signed in a way that is not accepted (%d)", n)
}
