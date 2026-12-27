// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"time"

	"go.graveland.dev/rafiki-relay/internal/apns"
	"go.graveland.dev/rafiki-relay/internal/store"
)

const (
	serverKeySize = ed25519.PublicKeySize
	// signaturePrefix keeps a signature for the relay from being one for anything else.
	signaturePrefix = "rafiki-relay push v1\n"
	signatureHeader = "Rafiki-Relay-Signature"
	clockSkew       = 5 * time.Minute
	maxExpiry       = 7 * 24 * time.Hour
)

// The kinds of push.
const (
	kindAlert      = "alert"      // shows a notification
	kindCount      = "count"      // changes the number on the icon and nothing else
	kindBackground = "background" // wakes the app, if iOS allows it
)

type pushRequest struct {
	Permit    string `json:"permit"`
	Time      int64  `json:"time"` // seconds since 1970
	Nonce     string `json:"nonce"`
	Kind      string `json:"kind"`
	Sealed    []byte `json:"sealed"`
	Count     *int   `json:"count"`
	Collapse  string `json:"collapse"`
	ExpiresIn int    `json:"expires_in"` // seconds
}

func (r *Relay) push(req *http.Request, body []byte) (any, error) {
	ctx, now := req.Context(), r.Now()
	var p pushRequest
	if json.Unmarshal(body, &p) != nil || !p.valid() {
		return nil, refuse(http.StatusBadRequest, "malformed", "The request cannot be read.")
	}
	key, blocked, err := r.Store.ServerKey(ctx, p.Permit)
	if errors.Is(err, store.ErrUnknown) {
		return nil, errPermitGone
	}
	if err != nil {
		return nil, err
	}
	signature, err := base64.StdEncoding.DecodeString(req.Header.Get(signatureHeader))
	if err != nil || !ed25519.Verify(key, append([]byte(signaturePrefix), body...), signature) {
		return nil, refuse(http.StatusForbidden, "signature", "The permit is for another server.")
	}
	if blocked {
		return nil, refuse(http.StatusForbidden, "blocked", "This server is blocked.")
	}
	sent := time.Unix(p.Time, 0)
	if d := now.Sub(sent); d > clockSkew || d < -clockSkew {
		return nil, refuse(http.StatusBadRequest, "time", "The clock of the server is wrong.")
	}
	if !r.used.first("p"+p.Permit+p.Nonce, now, sent.Add(clockSkew)) {
		return nil, refuse(http.StatusConflict, "repeated", "This push was sent before.")
	}
	if wait := r.perServer.take(string(key), now); wait > 0 {
		return nil, tooMany(wait)
	}
	perPermit := map[string]*limits{kindAlert: r.perAlert, kindCount: r.perCount, kindBackground: r.perBackground}[p.Kind]
	if wait := perPermit.take(p.Permit, now); wait > 0 {
		return nil, tooMany(wait)
	}
	target, err := r.Store.Use(ctx, p.Permit, p.Kind != kindBackground, p.Count, version(req.UserAgent()), now)
	if errors.Is(err, store.ErrUnknown) {
		return nil, errPermitGone
	}
	if err != nil {
		return nil, err
	}
	out, err := p.forApple(target, now)
	if err != nil {
		return nil, err
	}
	if err := r.send(ctx, out); err != nil {
		return nil, err
	}
	r.metrics.pushes.WithLabelValues(p.Kind).Inc()
	return struct{}{}, nil
}

var errPermitGone = refuse(http.StatusGone, "permit_gone", "The phone does not accept this server any more.")

func (p *pushRequest) valid() bool {
	if p.Permit == "" || len(p.Permit) > 64 || len(p.Nonce) < 16 || len(p.Nonce) > 64 || len(p.Collapse) > 64 || p.ExpiresIn < 0 {
		return false
	}
	if p.Count != nil && (*p.Count < 0 || *p.Count > 9999) {
		return false
	}
	switch p.Kind {
	case kindAlert:
		return len(p.Sealed) > 0
	case kindBackground:
		return p.Count == nil && len(p.Sealed) > 0
	case kindCount:
		return p.Count != nil && len(p.Sealed) == 0
	}
	return false
}

func (p *pushRequest) forApple(t store.Target, now time.Time) (apns.Push, error) {
	out := apns.Push{Token: t.Token, Development: t.Development, Type: "alert", Priority: 5, CollapseID: p.Collapse}
	if p.ExpiresIn > 0 {
		out.Expires = now.Add(min(time.Duration(p.ExpiresIn)*time.Second, maxExpiry))
	}
	aps := map[string]any{}
	if t.Total != nil && p.Kind != kindBackground {
		aps["badge"] = *t.Total
	}
	payload := map[string]any{"aps": aps}
	switch p.Kind {
	case kindAlert:
		out.Priority = 10
		// This text shows only when the app cannot open the sealed one.
		aps["alert"] = map[string]string{"title": "Rafiki", "body": "Open the app to see what is new."}
		aps["sound"] = "default"
		aps["mutable-content"] = 1
	case kindCount:
		// Apple keeps one push for a phone that is off. A number must not replace a notification there.
		out.Expires, out.CollapseID = time.Time{}, ""
	case kindBackground:
		out.Type = "background"
		aps["content-available"] = 1
	}
	if len(p.Sealed) > 0 {
		payload["permit"], payload["sealed"] = p.Permit, p.Sealed
	}
	var err error
	if out.Payload, err = json.Marshal(payload); err != nil {
		return out, err
	}
	if len(out.Payload) > apns.MaxPayload {
		return out, refuse(http.StatusRequestEntityTooLarge, "too_large", "The sealed text is too long.")
	}
	return out, nil
}

var versionPattern = regexp.MustCompile(`^rafikid/v?(\d{1,4}\.\d{1,4}\.\d{1,4})(?:[ +-]|$)`)

// version is the release in the User-Agent of a server, for the metrics.
func version(agent string) string {
	if m := versionPattern.FindStringSubmatch(agent); m != nil {
		return m[1]
	}
	return "unknown"
}
