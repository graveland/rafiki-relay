// SPDX-License-Identifier: Apache-2.0

// Command rafiki-relay passes push notifications from rafiki servers to Apple.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"go.graveland.dev/rafiki-relay/internal/apns"
	"go.graveland.dev/rafiki-relay/internal/attest"
	"go.graveland.dev/rafiki-relay/internal/relay"
	"go.graveland.dev/rafiki-relay/internal/store"
)

const usage = `usage: rafiki-relay [serve]
       rafiki-relay block <server key>
       rafiki-relay unblock <server key>
       rafiki-relay healthcheck
       rafiki-relay version

It is configured by environment variables; see README.md.
`

// version is the release tag, set by the linker.
var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "rafiki-relay:", err)
		os.Exit(1)
	}
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func run(args []string) error {
	switch {
	case len(args) == 0, len(args) == 1 && args[0] == "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return serve(ctx)
	case len(args) == 2 && (args[0] == "block" || args[0] == "unblock"):
		return block(args[1], args[0] == "block")
	case len(args) == 1 && args[0] == "healthcheck":
		return healthcheck()
	case len(args) == 1 && args[0] == "version":
		fmt.Println(version)
		return nil
	}
	_, _ = io.WriteString(os.Stderr, usage)
	return errors.New("unknown command")
}

func openStore() (*store.Store, error) { return store.Open(env("RELAY_DATABASE", "relay.db")) }

func block(text string, blocked bool) error {
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("a server key is 32 bytes in base64")
	}
	st, err := openStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()
	return st.Block(context.Background(), key, blocked)
}

// healthcheck is for the container, which has no other program to ask with.
func healthcheck() error {
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1" + env("RELAY_LISTEN", ":8080") + "/healthz")
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return nil
}

func serve(ctx context.Context) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	team, bundle, keyID, keyFile := os.Getenv("APPLE_TEAM_ID"), os.Getenv("APP_BUNDLE_ID"), os.Getenv("APNS_KEY_ID"), os.Getenv("APNS_KEY_FILE")
	for name, v := range map[string]string{"APPLE_TEAM_ID": team, "APP_BUNDLE_ID": bundle, "APNS_KEY_ID": keyID, "APNS_KEY_FILE": keyFile} {
		if v == "" {
			return fmt.Errorf("%s is not set", name)
		}
	}
	p8, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	apple, err := apns.New(p8, keyID, team, bundle)
	if err != nil {
		return err
	}
	st, err := openStore()
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	registry := prometheus.NewRegistry()
	registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	public := &http.Server{
		Addr: env("RELAY_LISTEN", ":8080"),
		Handler: relay.New(relay.Config{
			Store: st, Verifier: attest.New(team, bundle), Sender: apple, Metrics: registry, Log: log,
			ClientIPHeader: os.Getenv("RELAY_CLIENT_IP_HEADER"), Version: version,
		}),
		ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	private := &http.Server{Addr: env("RELAY_METRICS_LISTEN", ":9090"), Handler: mux, ReadTimeout: 15 * time.Second}

	failed := make(chan error, 2)
	for _, s := range []*http.Server{public, private} {
		go func() { failed <- s.ListenAndServe() }()
	}
	log.Info("started", "version", version, "app", team+"."+bundle, "listen", public.Addr, "metrics", private.Addr)
	select {
	case err = <-failed:
	case <-ctx.Done():
		err = nil
	}
	stopping, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return errors.Join(err, public.Shutdown(stopping), private.Shutdown(stopping))
}
