// SPDX-License-Identifier: Apache-2.0

// Package apns sends to Apple's push service with a token signing key.
package apns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// MaxPayload is Apple's limit for the whole JSON of a push.
const MaxPayload = 4096

// Apple wants one token reused for at least 20 and at most 60 minutes.
const tokenAge = 40 * time.Minute

const (
	productionURL  = "https://api.push.apple.com"
	developmentURL = "https://api.sandbox.push.apple.com"
)

// Push is one request to Apple.
type Push struct {
	Token       string // hex
	Development bool
	Payload     []byte
	Type        string // alert or background
	Priority    int
	CollapseID  string
	Expires     time.Time // zero: try once, do not store
}

// GoneError says that Apple no longer knows the token, since the given time if Apple gave one.
type GoneError struct {
	Reason string
	Since  time.Time
}

func (e *GoneError) Error() string { return "the push token is gone: " + e.Reason }

// StatusError is any other refusal.
type StatusError struct {
	Status int
	Reason string
}

func (e *StatusError) Error() string { return fmt.Sprintf("apple answered %d %s", e.Status, e.Reason) }

// Client sends pushes for one app.
type Client struct {
	key           *ecdsa.PrivateKey
	keyID, teamID string
	topic         string
	http          *http.Client
	urls          [2]string // production, development

	mu     sync.Mutex
	token  string
	issued time.Time
}

// New reads the .p8 file of a push key.
func New(p8 []byte, keyID, teamID, bundleID string) (*Client, error) {
	block, _ := pem.Decode(p8)
	if block == nil {
		return nil, errors.New("the push key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("push key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("the push key is not an EC key")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ForceAttemptHTTP2 = true
	return &Client{
		key: key, keyID: keyID, teamID: teamID, topic: bundleID,
		http: &http.Client{Timeout: 15 * time.Second, Transport: transport},
		urls: [2]string{productionURL, developmentURL},
	}, nil
}

// UseServer sends everything to another server, for tests.
func (c *Client) UseServer(url string, client *http.Client) {
	c.urls, c.http = [2]string{url, url}, client
}

func (c *Client) bearer(now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && now.Sub(c.issued) < tokenAge {
		return c.token, nil
	}
	part := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	text := part(map[string]string{"alg": "ES256", "kid": c.keyID}) + "." +
		part(map[string]any{"iss": c.teamID, "iat": now.Unix()})
	digest := sha256.Sum256([]byte(text))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return "", err
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	c.token, c.issued = text+"."+base64.RawURLEncoding.EncodeToString(signature), now
	return c.token, nil
}

func (c *Client) forgetToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == token {
		c.token = ""
	}
}

// Send delivers one push to Apple.
func (c *Client) Send(ctx context.Context, p Push) error {
	bearer, err := c.bearer(time.Now())
	if err != nil {
		return err
	}
	base := c.urls[0]
	if p.Development {
		base = c.urls[1]
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+p.Token, bytes.NewReader(p.Payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "bearer "+bearer)
	req.Header.Set("Apns-Topic", c.topic)
	req.Header.Set("Apns-Push-Type", p.Type)
	req.Header.Set("Apns-Priority", strconv.Itoa(p.Priority))
	expires := int64(0)
	if !p.Expires.IsZero() {
		expires = p.Expires.Unix()
	}
	req.Header.Set("Apns-Expiration", strconv.FormatInt(expires, 10))
	if p.CollapseID != "" {
		req.Header.Set("Apns-Collapse-Id", p.CollapseID)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var body struct {
		Reason    string `json:"reason"`
		Timestamp int64  `json:"timestamp"` // milliseconds
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body)
	switch body.Reason {
	case "Unregistered", "ExpiredToken", "BadDeviceToken", "DeviceTokenNotForTopic":
		gone := &GoneError{Reason: body.Reason}
		if body.Timestamp > 0 {
			gone.Since = time.UnixMilli(body.Timestamp)
		}
		return gone
	case "ExpiredProviderToken":
		c.forgetToken(bearer)
	}
	return &StatusError{Status: resp.StatusCode, Reason: body.Reason}
}
