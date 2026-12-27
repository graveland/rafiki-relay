// SPDX-License-Identifier: Apache-2.0

package apns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func client(t *testing.T, h http.HandlerFunc) (*Client, *ecdsa.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := New(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), "KEY", "TEAM", "dev.example.app")
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	c.UseServer(s.URL, s.Client())
	return c, &key.PublicKey
}

func TestSend(t *testing.T) {
	var got *http.Request
	var body []byte
	c, public := client(t, func(_ http.ResponseWriter, r *http.Request) {
		got = r
		body, _ = io.ReadAll(r.Body)
	})
	err := c.Send(context.Background(), Push{
		Token: "abcd", Payload: []byte(`{}`), Type: "alert", Priority: 10, CollapseID: "x", Expires: time.Unix(99, 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.URL.Path != "/3/device/abcd" || string(body) != "{}" {
		t.Fatalf("%s %s", got.URL, body)
	}
	for k, want := range map[string]string{
		"apns-topic": "dev.example.app", "apns-push-type": "alert", "apns-priority": "10", "apns-expiration": "99", "apns-collapse-id": "x",
	} {
		if v := got.Header.Get(k); v != want {
			t.Errorf("%s: %q", k, v)
		}
	}
	parts := strings.Split(strings.TrimPrefix(got.Header.Get("Authorization"), "bearer "), ".")
	header, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if string(header) != `{"alg":"ES256","kid":"KEY"}` {
		t.Errorf("header %s", header)
	}
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(public, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		t.Error("the token is not signed by the push key")
	}
}

func TestBearerIsReusedThenRenewed(t *testing.T) {
	c, _ := client(t, nil)
	now := time.Now()
	first, _ := c.bearer(now)
	if again, _ := c.bearer(now.Add(tokenAge - time.Second)); again != first {
		t.Error("Apple refuses tokens that change too often")
	}
	if later, _ := c.bearer(now.Add(tokenAge)); later == first {
		t.Error("Apple refuses tokens older than an hour")
	}
}

func TestRefusals(t *testing.T) {
	status, answer := 0, ""
	var seen []string
	c, _ := client(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	})
	send := func() error { return c.Send(context.Background(), Push{Token: "a", Type: "alert"}) }

	status, answer = 410, `{"reason":"Unregistered","timestamp":1700000000000}`
	var gone *GoneError
	if err := send(); !errors.As(err, &gone) || gone.Since.Unix() != 1700000000 {
		t.Errorf("got %v", err)
	}
	status, answer = 403, `{"reason":"ExpiredProviderToken"}`
	var other *StatusError
	if err := send(); !errors.As(err, &other) || other.Status != 403 {
		t.Errorf("got %v", err)
	}
	_ = send()
	if seen[1] == seen[2] {
		t.Error("a token that Apple calls expired was used again")
	}
	status, answer = 503, `not json`
	if err := send(); !errors.As(err, &other) || other.Status != 503 {
		t.Errorf("got %v", err)
	}
}
