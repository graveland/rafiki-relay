// SPDX-License-Identifier: Apache-2.0

// Command simrelay is a relay for tests with the iOS simulator, which has no App Attest: it trusts any
// P-256 key. With APNS_KEY_FILE, APNS_KEY_ID and APPLE_TEAM_ID set it delivers through Apple's
// development service. Without them it uses `xcrun simctl push`, which shows a notification without
// starting the extension that decrypts it. It listens on the loopback address only.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"go.graveland.dev/rafiki-relay/internal/apns"
	"go.graveland.dev/rafiki-relay/internal/attest"
	"go.graveland.dev/rafiki-relay/internal/relay"
	"go.graveland.dev/rafiki-relay/internal/store"
)

// verifier takes the public key itself as attestation and a plain signature as assertion.
type verifier struct{ counter atomic.Uint32 }

func (v *verifier) Attestation(keyID, object, _ []byte) (attest.Key, error) {
	if id := sha256.Sum256(object); !bytes.Equal(id[:], keyID) {
		return attest.Key{}, fmt.Errorf("%w: the key has another ID", attest.ErrInvalid)
	}
	return attest.Key{ID: keyID, Public: object, Environment: attest.Development}, nil
}

func (v *verifier) Assertion(publicKey, object, data []byte) (uint32, error) {
	parsed, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", attest.ErrInvalid, err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	client := sha256.Sum256(data)
	// CryptoKit hashes what it signs, which here is the hash that App Attest would be given.
	digest := sha256.Sum256(client[:])
	if !ok || !ecdsa.VerifyASN1(key, digest[:], object) {
		return 0, fmt.Errorf("%w: wrong signature", attest.ErrInvalid)
	}
	return v.counter.Add(1), nil
}

type simctl struct{ device, app string }

func (s simctl) Send(ctx context.Context, p apns.Push) error {
	cmd := exec.CommandContext(ctx, "xcrun", "simctl", "push", s.device, s.app, "-")
	cmd.Stdin = bytes.NewReader(p.Payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// logged writes down what goes to Apple, without the sealed text.
type logged struct{ relay.Sender }

func (l logged) Send(ctx context.Context, p apns.Push) error {
	var payload struct {
		Aps json.RawMessage `json:"aps"`
	}
	_ = json.Unmarshal(p.Payload, &payload)
	err := l.Sender.Send(ctx, p)
	slog.Info("push", "type", p.Type, "aps", string(payload.Aps), "error", err)
	return err
}

func main() {
	listen := flag.String("listen", "127.0.0.1:18037", "loopback address")
	device := flag.String("device", "booted", "name of the simulator")
	app := flag.String("app", "dev.graveland.rafiki", "bundle ID")
	database := flag.String("database", ":memory:", "file of the database")
	flag.Parse()
	var sender relay.Sender = simctl{*device, *app}
	if file := os.Getenv("APNS_KEY_FILE"); file != "" {
		p8, err := os.ReadFile(file)
		if err == nil {
			sender, err = apns.New(p8, os.Getenv("APNS_KEY_ID"), os.Getenv("APPLE_TEAM_ID"), *app)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "simrelay:", err)
			os.Exit(1)
		}
	}
	st, err := store.Open(*database)
	if err == nil {
		v := &verifier{}
		v.counter.Store(uint32(time.Now().Unix()))
		server := &http.Server{Addr: *listen, ReadHeaderTimeout: 10 * time.Second, Handler: relay.New(relay.Config{
			Store: st, Verifier: v, Sender: logged{sender}, Metrics: prometheus.NewRegistry(), Log: slog.Default(),
		})}
		err = server.ListenAndServe()
	}
	fmt.Fprintln(os.Stderr, "simrelay:", err)
	os.Exit(1)
}
