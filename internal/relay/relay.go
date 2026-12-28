// SPDX-License-Identifier: Apache-2.0

// Package relay is the public HTTP service. PROTOCOL.md describes it for those who write a client.
package relay

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"go.graveland.dev/rafiki-relay/internal/apns"
	"go.graveland.dev/rafiki-relay/internal/attest"
	"go.graveland.dev/rafiki-relay/internal/store"
)

const (
	maxBody         = 16 << 10
	challengeLife   = 5 * time.Minute
	pendingLife     = 10 * time.Minute
	maxCodeAttempts = 5
)

// Verifier checks what a phone signed.
type Verifier interface {
	Attestation(keyID, object, data []byte) (attest.Key, error)
	Assertion(publicKey, object, data []byte) (uint32, error)
}

// Sender hands a push to Apple.
type Sender interface {
	Send(ctx context.Context, p apns.Push) error
}

// Config is what a relay needs.
type Config struct {
	Store    *store.Store
	Verifier Verifier
	Sender   Sender
	Metrics  prometheus.Registerer
	Log      *slog.Logger
	// ClientIPHeader names the header in which the proxy in front gives the caller's address. Its last
	// value is used. Empty: the address of the connection.
	ClientIPHeader string
	// Version is part of the answer of /healthz, which is how a deployment finds
	// out that it arrived.
	Version string
	Now     func() time.Time
}

// Relay is an http.Handler.
type Relay struct {
	Config
	mux     *http.ServeMux
	secret  [32]byte // signs challenges; a restart voids them
	used    *once    // challenges and push nonces
	metrics *metrics

	mu      sync.Mutex
	pending map[string]*pending // by key ID

	perAddress, perToken                         *limits
	perServer, perAlert, perCount, perBackground *limits
}

// pending is a phone that has not yet returned the code sent to its token.
type pending struct {
	device   store.Device
	code     string
	attempts int
	expires  time.Time
}

// New returns the relay.
func New(c Config) *Relay {
	if c.Now == nil {
		c.Now = time.Now
	}
	r := &Relay{
		Config: c, mux: http.NewServeMux(), used: newOnce(), metrics: newMetrics(c.Metrics, c.Store), pending: map[string]*pending{},
		perAddress:    newLimits(100*time.Millisecond, 300),
		perToken:      newLimits(2*time.Minute, 5),
		perServer:     newLimits(time.Second, 300),
		perAlert:      newLimits(time.Minute, 20),
		perCount:      newLimits(20*time.Second, 30),
		perBackground: newLimits(20*time.Minute, 3),
	}
	_, _ = rand.Read(r.secret[:])
	r.handle("GET /v1/challenge", "challenge", r.challenge)
	r.handle("POST /v1/devices/register", "register", r.register)
	r.handle("POST /v1/devices/token", "token", r.token)
	r.handle("POST /v1/devices/confirm", "confirm", r.confirm)
	r.handle("POST /v1/devices/status", "status", r.status)
	r.handle("POST /v1/permits/create", "permit", r.permit)
	r.handle("POST /v1/permits/revoke", "revoke", r.revoke)
	r.handle("POST /v1/push", "push", r.push)
	r.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok "+c.Version+"\n") })
	return r
}

func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.mux.ServeHTTP(w, req) }

// refusal is an answer other than 200.
type refusal struct {
	status  int
	code    string
	message string
	wait    time.Duration
}

func (e *refusal) Error() string { return e.message }

func refuse(status int, code, message string) error {
	return &refusal{status: status, code: code, message: message}
}

func tooMany(wait time.Duration) error {
	return &refusal{http.StatusTooManyRequests, "too_many", "Too many requests.", wait}
}

func (r *Relay) handle(pattern, call string, f func(*http.Request, []byte) (any, error)) {
	r.mux.HandleFunc(pattern, func(w http.ResponseWriter, req *http.Request) {
		answer, err := func() (any, error) {
			if wait := r.perAddress.take(r.address(req), r.Now()); wait > 0 {
				return nil, tooMany(wait)
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
			if err != nil {
				return nil, refuse(http.StatusRequestEntityTooLarge, "too_large", "The request is too large.")
			}
			return f(req, body)
		}()
		outcome, status := "ok", http.StatusOK
		if err != nil {
			var e *refusal
			if !errors.As(err, &e) {
				r.Log.Error("request failed", "call", call, "error", err)
				e = &refusal{status: http.StatusInternalServerError, code: "internal", message: "The relay has a problem."}
			}
			outcome, status = e.code, e.status
			if e.wait > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(e.wait.Seconds()))))
			}
			answer = map[string]string{"error": e.code, "message": e.message}
		}
		r.metrics.requests.WithLabelValues(call, outcome).Inc()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(answer)
	})
}

// address is what the limits of a caller are kept under. One IPv6 customer holds a whole /64.
func (r *Relay) address(req *http.Request) string {
	text, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		text = req.RemoteAddr
	}
	if r.ClientIPHeader != "" {
		if v := req.Header.Values(r.ClientIPHeader); len(v) > 0 {
			parts := strings.Split(v[len(v)-1], ",")
			text = strings.TrimSpace(parts[len(parts)-1])
		}
	}
	ip, err := netip.ParseAddr(text)
	if err != nil {
		return "unknown"
	}
	if ip = ip.Unmap(); ip.Is6() {
		if p, err := ip.WithZone("").Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

// ---- Challenges

func (r *Relay) challenge(*http.Request, []byte) (any, error) {
	raw := binary.BigEndian.AppendUint64(nil, uint64(r.Now().Unix()))
	raw = append(raw, rand.Text()...)
	raw = append(raw, r.sign(raw)...)
	return map[string]any{
		"challenge": base64.RawURLEncoding.EncodeToString(raw), "expires_in": int(challengeLife.Seconds()),
	}, nil
}

func (r *Relay) sign(b []byte) []byte {
	h := hmac.New(sha256.New, r.secret[:])
	h.Write(b)
	return h.Sum(nil)
}

func (r *Relay) useChallenge(text string) error {
	bad := refuse(http.StatusBadRequest, "challenge", "The challenge is not valid any more.")
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(raw) < 8+sha256.Size {
		return bad
	}
	body, mac := raw[:len(raw)-sha256.Size], raw[len(raw)-sha256.Size:]
	if !hmac.Equal(mac, r.sign(body)) {
		return bad
	}
	now := r.Now()
	expires := time.Unix(int64(binary.BigEndian.Uint64(body)), 0).Add(challengeLife)
	if now.After(expires) || !r.used.first("c"+string(body), now, expires) {
		return bad
	}
	return nil
}

// ---- Phones

// envelope is every request of a phone. Data is JSON, kept as bytes because the proof is over them.
type envelope struct {
	KeyID []byte `json:"key_id"`
	Data  []byte `json:"data"`
	Proof []byte `json:"proof"`
}

type data struct {
	Call      string `json:"call"`
	Challenge string `json:"challenge"`
	Token     string `json:"token"`
	Code      string `json:"code"`
	ServerKey []byte `json:"server_key"`
	Permit    string `json:"permit"`
}

func (r *Relay) open(call string, body []byte) (envelope, data, error) {
	var e envelope
	var d data
	if json.Unmarshal(body, &e) != nil || json.Unmarshal(e.Data, &d) != nil || len(e.KeyID) != sha256.Size {
		return e, d, refuse(http.StatusBadRequest, "malformed", "The request cannot be read.")
	}
	// The name is signed, so that a proof for one call is no proof for another.
	if d.Call != call {
		return e, d, refuse(http.StatusBadRequest, "malformed", "The data is for another call.")
	}
	return e, d, r.useChallenge(d.Challenge)
}

func proof(err error) error {
	if errors.Is(err, attest.ErrInvalid) {
		return refuse(http.StatusForbidden, "proof", err.Error())
	}
	return err
}

// signed opens a request that a known phone signed.
func (r *Relay) signed(ctx context.Context, call string, body []byte) (store.Device, data, error) {
	e, d, err := r.open(call, body)
	if err != nil {
		return store.Device{}, d, err
	}
	device, err := r.Store.Device(ctx, e.KeyID)
	if errors.Is(err, store.ErrUnknown) {
		return device, d, refuse(http.StatusNotFound, "device_unknown", "Register this phone again.")
	}
	if err != nil {
		return device, d, err
	}
	device.Counter, err = r.Verifier.Assertion(device.PublicKey, e.Proof, e.Data)
	if err != nil {
		return device, d, proof(err)
	}
	if err := r.Store.RaiseCounter(ctx, e.KeyID, device.Counter); errors.Is(err, store.ErrCounter) {
		return device, d, refuse(http.StatusForbidden, "proof", "This signature was used before.")
	} else if err != nil {
		return device, d, err
	}
	return device, d, nil
}

func (r *Relay) register(req *http.Request, body []byte) (any, error) {
	e, d, err := r.open("register", body)
	if err != nil {
		return nil, err
	}
	key, err := r.Verifier.Attestation(e.KeyID, e.Proof, e.Data)
	if err != nil {
		return nil, proof(err)
	}
	return r.sendCode(req.Context(), store.Device{
		KeyID: key.ID, PublicKey: key.Public, Token: d.Token, Development: key.Environment == attest.Development,
	})
}

func (r *Relay) token(req *http.Request, body []byte) (any, error) {
	device, d, err := r.signed(req.Context(), "token", body)
	if err != nil {
		return nil, err
	}
	device.Token = d.Token
	return r.sendCode(req.Context(), device)
}

// sendCode proves that the phone holds its push token: only the holder sees the code. Without this,
// a manipulated app could name the token of another phone.
func (r *Relay) sendCode(ctx context.Context, device store.Device) (any, error) {
	if !validToken(device.Token) {
		return nil, refuse(http.StatusBadRequest, "malformed", "This is not a push token.")
	}
	device.Token = strings.ToLower(device.Token)
	now := r.Now()
	if wait := r.perToken.take(device.Token, now); wait > 0 {
		return nil, tooMany(wait)
	}
	p := &pending{device: device, code: rand.Text(), expires: now.Add(pendingLife)}
	r.mu.Lock()
	for k, old := range r.pending {
		if now.After(old.expires) {
			delete(r.pending, k)
		}
	}
	r.pending[string(device.KeyID)] = p
	r.mu.Unlock()
	payload, _ := json.Marshal(map[string]any{
		"aps":  map[string]any{"alert": map[string]string{"title": "Rafiki", "body": "Notifications are being set up."}},
		"code": p.code,
	})
	err := r.send(ctx, apns.Push{
		Token: device.Token, Development: device.Development, Payload: payload,
		Type: "alert", Priority: 10, CollapseID: "code", Expires: p.expires,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"expires_in": int(pendingLife.Seconds())}, nil
}

func validToken(s string) bool {
	if len(s) < 64 || len(s) > 200 || len(s)%2 != 0 {
		return false
	}
	return strings.Trim(s, "0123456789abcdefABCDEF") == ""
}

func (r *Relay) confirm(req *http.Request, body []byte) (any, error) {
	e, d, err := r.open("confirm", body)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	p := r.pending[string(e.KeyID)]
	if p != nil && r.Now().After(p.expires) {
		p = nil
	}
	r.mu.Unlock()
	if p == nil {
		return nil, refuse(http.StatusNotFound, "code", "No code is expected. Register again.")
	}
	counter, err := r.Verifier.Assertion(p.device.PublicKey, e.Proof, e.Data)
	if err != nil {
		return nil, proof(err)
	}
	r.mu.Lock()
	ok := hmac.Equal([]byte(d.Code), []byte(p.code)) && counter > p.device.Counter
	p.attempts++
	if r.pending[string(e.KeyID)] != p {
		ok = false // used, or replaced by a newer code
	} else if ok || p.attempts >= maxCodeAttempts {
		delete(r.pending, string(e.KeyID))
	}
	r.mu.Unlock()
	if !ok {
		return nil, refuse(http.StatusForbidden, "code", "This is not the code.")
	}
	device := p.device
	device.Counter = counter
	return struct{}{}, r.Store.PutDevice(req.Context(), device, r.Now())
}

func (r *Relay) status(req *http.Request, body []byte) (any, error) {
	device, d, err := r.signed(req.Context(), "status", body)
	if err != nil {
		return nil, err
	}
	permits, err := r.Store.Permits(req.Context(), device.KeyID)
	if err != nil {
		return nil, err
	}
	type permit struct {
		Permit    string `json:"permit"`
		ServerKey []byte `json:"server_key"`
	}
	list := []permit{}
	for _, p := range permits {
		list = append(list, permit{p.ID, p.ServerKey})
	}
	return map[string]any{"token_current": strings.EqualFold(d.Token, device.Token), "permits": list}, nil
}

func (r *Relay) permit(req *http.Request, body []byte) (any, error) {
	device, d, err := r.signed(req.Context(), "permit", body)
	if err != nil {
		return nil, err
	}
	if len(d.ServerKey) != serverKeySize {
		return nil, refuse(http.StatusBadRequest, "malformed", "This is not a server key.")
	}
	id, err := r.Store.PutPermit(req.Context(), device.KeyID, d.ServerKey)
	if errors.Is(err, store.ErrTooMany) {
		return nil, refuse(http.StatusConflict, "too_many_permits", "This phone has too many servers.")
	}
	return map[string]string{"permit": id}, err
}

func (r *Relay) revoke(req *http.Request, body []byte) (any, error) {
	device, d, err := r.signed(req.Context(), "revoke", body)
	if err != nil {
		return nil, err
	}
	return struct{}{}, r.Store.DeletePermit(req.Context(), device.KeyID, d.Permit)
}

// send hands a push to Apple and translates its refusals.
func (r *Relay) send(ctx context.Context, p apns.Push) error {
	start := time.Now()
	err := r.Sender.Send(ctx, p)
	answer := "ok"
	var gone *apns.GoneError
	var status *apns.StatusError
	switch {
	case err == nil:
	case errors.As(err, &gone):
		answer = "gone"
		removed, dbErr := r.Store.ForgetToken(context.WithoutCancel(ctx), p.Token, gone.Since)
		if dbErr != nil {
			r.Log.Error("could not remove a phone", "error", dbErr)
		}
		if removed {
			r.metrics.gone.Inc()
		}
		err = refuse(http.StatusGone, "phone_gone", "Apple no longer knows this phone.")
	case errors.As(err, &status):
		answer = strconv.Itoa(status.Status)
		r.Log.Warn("apple refused a push", "status", status.Status, "reason", status.Reason)
		err = &refusal{http.StatusServiceUnavailable, "apple", "Apple did not take the push.", 30 * time.Second}
	default:
		answer = "unreachable"
		r.Log.Warn("apple cannot be reached", "error", err)
		err = &refusal{http.StatusServiceUnavailable, "apple", "Apple cannot be reached.", 30 * time.Second}
	}
	r.metrics.apple.WithLabelValues(answer).Observe(time.Since(start).Seconds())
	return err
}
