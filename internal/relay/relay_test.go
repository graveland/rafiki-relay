// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"go.graveland.dev/rafiki-relay/internal/apns"
	"go.graveland.dev/rafiki-relay/internal/attest"
	"go.graveland.dev/rafiki-relay/internal/attest/attesttest"
	"go.graveland.dev/rafiki-relay/internal/store"
)

// apple records what it is sent, and answers with err.
type apple struct {
	mu   sync.Mutex
	sent []apns.Push
	err  error
}

func (a *apple) Send(_ context.Context, p apns.Push) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sent = append(a.sent, p)
	return a.err
}

func (a *apple) last(t *testing.T) (apns.Push, map[string]any) {
	t.Helper()
	if len(a.sent) == 0 {
		t.Fatal("nothing was sent to Apple")
	}
	p := a.sent[len(a.sent)-1]
	var payload map[string]any
	if err := json.Unmarshal(p.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	return p, payload
}

type fixture struct {
	t         *testing.T
	now       time.Time
	authority *attesttest.Authority
	apple     *apple
	relay     *Relay
	registry  *prometheus.Registry
}

const testApp = "TEAM123456.dev.example.app"

func setup(t *testing.T) *fixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "relay.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &fixture{t: t, now: time.Now(), authority: attesttest.NewAuthority(t), apple: &apple{}, registry: prometheus.NewRegistry()}
	f.relay = New(Config{
		Store: st, Verifier: attest.NewWithRoots("TEAM123456", "dev.example.app", f.authority.Roots, time.Now),
		Sender: f.apple, Metrics: f.registry, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return f.now }, Version: "v1.2.3",
	})
	return f
}

// The machine and the release workflow compare this answer with the tag.
func TestHealthNamesTheVersion(t *testing.T) {
	w := httptest.NewRecorder()
	setup(t).relay.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if got := w.Body.String(); w.Code != http.StatusOK || got != "ok v1.2.3\n" {
		t.Fatalf("got %d %q", w.Code, got)
	}
}

func (f *fixture) do(req *http.Request, want int, code string) map[string]any {
	f.t.Helper()
	w := httptest.NewRecorder()
	f.relay.ServeHTTP(w, req)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		f.t.Fatalf("%d %q", w.Code, w.Body)
	}
	if got, _ := out["error"].(string); w.Code != want || got != code {
		f.t.Fatalf("want %d %q, got %d %s", want, code, w.Code, w.Body)
	}
	return out
}

func (f *fixture) challenge() string {
	f.t.Helper()
	return f.do(httptest.NewRequest("GET", "/v1/challenge", nil), 200, "")["challenge"].(string)
}

var paths = map[string]string{
	"register": "/v1/devices/register", "token": "/v1/devices/token", "confirm": "/v1/devices/confirm",
	"status": "/v1/devices/status", "permit": "/v1/permits/create", "revoke": "/v1/permits/revoke",
}

type values map[string]any

func request(path string, keyID, data, proof []byte) *http.Request {
	body, _ := json.Marshal(envelope{keyID, data, proof})
	return httptest.NewRequest("POST", path, bytes.NewReader(body))
}

// call does a call of a phone with a new challenge.
func (f *fixture) call(d *attesttest.Device, call string, v values, want int, code string) map[string]any {
	f.t.Helper()
	all := values{"call": call, "challenge": f.challenge()}
	for k, x := range v {
		all[k] = x
	}
	data, _ := json.Marshal(all)
	proof := d.Assert
	if call == "register" {
		proof = d.Attest
	}
	return f.do(request(paths[call], d.KeyID, data, proof(f.t, data)), want, code)
}

func (f *fixture) code() string {
	f.t.Helper()
	_, payload := f.apple.last(f.t)
	return payload["code"].(string)
}

func token(c string) string { return strings.Repeat(c, 64) }

// phone registers a phone the whole way.
func (f *fixture) phone(tok string) *attesttest.Device {
	f.t.Helper()
	d := f.authority.NewDevice(f.t, testApp)
	f.call(d, "register", values{"token": tok}, 200, "")
	f.call(d, "confirm", values{"code": f.code()}, 200, "")
	return d
}

type server struct {
	public  ed25519.PublicKey
	private ed25519.PrivateKey
}

func newServer(t *testing.T) server {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return server{public, private}
}

func (f *fixture) permit(d *attesttest.Device, s server) string {
	f.t.Helper()
	return f.call(d, "permit", values{"server_key": []byte(s.public)}, 200, "")["permit"].(string)
}

func (s server) request(v values) *http.Request {
	body, _ := json.Marshal(v)
	req := httptest.NewRequest("POST", "/v1/push", bytes.NewReader(body))
	signature := ed25519.Sign(s.private, append([]byte(signaturePrefix), body...))
	req.Header.Set(signatureHeader, base64.StdEncoding.EncodeToString(signature))
	req.Header.Set("User-Agent", "rafikid/0.9.23")
	return req
}

func (f *fixture) message(permit, kind string, more values) values {
	v := values{"permit": permit, "time": f.now.Unix(), "nonce": rand.Text(), "kind": kind}
	if kind != kindCount {
		v["sealed"] = []byte("sealed text")
	}
	for k, x := range more {
		v[k] = x
	}
	return v
}

func (f *fixture) push(s server, permit, kind string, more values, want int, code string) {
	f.t.Helper()
	f.do(s.request(f.message(permit, kind, more)), want, code)
}

func TestFromRegistrationToPush(t *testing.T) {
	f := setup(t)
	d, s := f.phone(token("a")), newServer(t)
	permit := f.permit(d, s)
	if again := f.permit(d, s); again != permit {
		t.Error("asking again made another permit")
	}
	status := f.call(d, "status", values{"token": token("A")}, 200, "")
	if status["token_current"] != true || len(status["permits"].([]any)) != 1 {
		t.Errorf("%v", status)
	}
	f.push(s, permit, kindAlert, values{"count": 2, "collapse": "q", "expires_in": 60}, 200, "")
	p, payload := f.apple.last(t)
	aps := payload["aps"].(map[string]any)
	if p.Token != token("a") || p.Type != "alert" || p.Priority != 10 || p.CollapseID != "q" || p.Expires.Sub(f.now) != time.Minute {
		t.Errorf("%+v", p)
	}
	if aps["badge"] != 2.0 || aps["mutable-content"] != 1.0 || payload["permit"] != permit || payload["sealed"] == nil {
		t.Errorf("%s", p.Payload)
	}
	f.call(d, "revoke", values{"permit": permit}, 200, "")
	f.push(s, permit, kindAlert, nil, 410, "permit_gone")
}

func TestAServerReachesOnlyPhonesThatAcceptedIt(t *testing.T) {
	f := setup(t)
	x, y := newServer(t), newServer(t)
	permitY := f.permit(f.phone(token("a")), y)
	sent := len(f.apple.sent)
	f.push(x, permitY, kindAlert, nil, 403, "signature")
	f.push(x, "made up", kindAlert, nil, 410, "permit_gone")
	req := y.request(f.message(permitY, kindAlert, nil))
	body, _ := io.ReadAll(req.Body)
	req.Body = io.NopCloser(bytes.NewReader(bytes.Replace(body, []byte(`"alert"`), []byte(`"alert" `), 1)))
	f.do(req, 403, "signature")
	if len(f.apple.sent) != sent {
		t.Error("something was sent")
	}
}

func TestAPhoneRevokesOnlyItsOwnPermits(t *testing.T) {
	f := setup(t)
	a, b, s := f.phone(token("a")), f.phone(token("b")), newServer(t)
	permit := f.permit(a, s)
	f.call(b, "revoke", values{"permit": permit}, 200, "")
	f.push(s, permit, kindAlert, nil, 200, "")
}

func TestAPushIsAcceptedOnce(t *testing.T) {
	f := setup(t)
	s := newServer(t)
	permit := f.permit(f.phone(token("a")), s)
	m := f.message(permit, kindAlert, nil)
	f.do(s.request(m), 200, "")
	f.do(s.request(m), 409, "repeated")
	for _, off := range []time.Duration{-6 * time.Minute, 6 * time.Minute} {
		f.push(s, permit, kindAlert, values{"time": f.now.Add(off).Unix()}, 400, "time")
	}
	f.now = f.now.Add(time.Hour)
	f.do(s.request(m), 400, "time")
}

func TestTheNumberIsTheSumOfTheServers(t *testing.T) {
	f := setup(t)
	d, x, y := f.phone(token("a")), newServer(t), newServer(t)
	px, py := f.permit(d, x), f.permit(d, y)
	badge := func(want any) apns.Push {
		t.Helper()
		p, payload := f.apple.last(t)
		if got := payload["aps"].(map[string]any)["badge"]; got != want {
			t.Errorf("want %v, got %v", want, got)
		}
		return p
	}
	f.push(x, px, kindAlert, nil, 200, "")
	badge(nil)
	f.push(x, px, kindCount, values{"count": 3, "expires_in": 60, "collapse": "x"}, 200, "")
	p := badge(3.0)
	if !p.Expires.IsZero() || p.CollapseID != "" || string(p.Payload) != `{"aps":{"badge":3}}` {
		t.Errorf("a number could replace a notification: %+v %s", p, p.Payload)
	}
	f.push(y, py, kindCount, values{"count": 1}, 200, "")
	badge(4.0)
	f.push(x, px, kindBackground, nil, 200, "")
	if p := badge(nil); p.Type != "background" || p.Priority != 5 {
		t.Errorf("%+v", p)
	}
	f.push(y, py, kindCount, values{"count": 0}, 200, "")
	badge(3.0)
}

func TestMalformedPushes(t *testing.T) {
	f := setup(t)
	s := newServer(t)
	permit := f.permit(f.phone(token("a")), s)
	for name, v := range map[string]values{
		"kind": {"kind": "loud"}, "no text": {"sealed": nil}, "negative": {"count": -1}, "huge": {"count": 10000},
		"nonce": {"nonce": "short"}, "collapse": {"collapse": strings.Repeat("x", 65)}, "expiry": {"expires_in": -1}, "permit": {"permit": ""},
	} {
		t.Run(name, func(t *testing.T) { f.push(s, permit, kindAlert, v, 400, "malformed") })
	}
	f.push(s, permit, kindCount, nil, 400, "malformed")
	f.push(s, permit, kindBackground, values{"count": 1}, 400, "malformed")
	f.push(s, permit, kindAlert, values{"sealed": make([]byte, 3000)}, 413, "too_large")
	f.push(s, permit, kindAlert, values{"sealed": make([]byte, 20000)}, 413, "too_large")
	f.push(s, permit, kindAlert, values{"sealed": make([]byte, 2800)}, 200, "")
}

func TestLimits(t *testing.T) {
	f := setup(t)
	s := newServer(t)
	permit := f.permit(f.phone(token("a")), s)
	for range 20 {
		f.push(s, permit, kindAlert, nil, 200, "")
	}
	w := httptest.NewRecorder()
	f.relay.ServeHTTP(w, s.request(f.message(permit, kindAlert, nil)))
	if w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Errorf("%d %q", w.Code, w.Header())
	}
	f.push(s, permit, kindCount, values{"count": 1}, 200, "")
	f.push(s, f.permit(f.phone(token("b")), s), kindAlert, nil, 200, "")
	f.now = f.now.Add(time.Minute)
	f.push(s, permit, kindAlert, nil, 200, "")
	f.push(s, permit, kindAlert, nil, 429, "too_many")
}

func TestAPhoneThatIsGone(t *testing.T) {
	f := setup(t)
	d, s := f.phone(token("a")), newServer(t)
	permit := f.permit(d, s)
	f.apple.err = &apns.StatusError{Status: 500}
	f.push(s, permit, kindAlert, nil, 503, "apple")
	f.apple.err = &apns.GoneError{Reason: "Unregistered", Since: f.now.Add(-time.Hour)}
	f.push(s, permit, kindAlert, nil, 410, "phone_gone")
	f.apple.err = nil
	f.push(s, permit, kindAlert, nil, 200, "") // it proved its token after Apple's date
	f.apple.err = &apns.GoneError{Reason: "Unregistered", Since: f.now.Add(time.Second)}
	f.push(s, permit, kindAlert, nil, 410, "phone_gone")
	f.apple.err = nil
	f.push(s, permit, kindAlert, nil, 410, "permit_gone")
	f.call(d, "status", nil, 404, "device_unknown")
}

func TestTheTokenHasToBeProved(t *testing.T) {
	f := setup(t)
	f.call(f.authority.NewDevice(t, testApp), "confirm", values{"code": "x"}, 404, "code")
	d := f.authority.NewDevice(t, testApp)
	f.call(d, "register", values{"token": "not a token"}, 400, "malformed")
	f.call(d, "register", values{"token": token("a")}, 200, "")
	code := f.code()
	f.call(d, "permit", values{"server_key": make([]byte, 32)}, 404, "device_unknown")
	for range maxCodeAttempts {
		f.call(d, "confirm", values{"code": "wrong"}, 403, "code")
	}
	f.call(d, "confirm", values{"code": code}, 404, "code")

	d = f.authority.NewDevice(t, testApp)
	f.call(d, "register", values{"token": token("b")}, 200, "")
	f.now = f.now.Add(pendingLife + time.Second)
	f.call(d, "confirm", values{"code": f.code()}, 404, "code")
}

func TestANewTokenIsProvedToo(t *testing.T) {
	f := setup(t)
	d, s := f.phone(token("a")), newServer(t)
	permit := f.permit(d, s)
	f.call(d, "token", values{"token": token("b")}, 200, "")
	f.push(s, permit, kindAlert, nil, 200, "")
	if p, _ := f.apple.last(t); p.Token != token("a") {
		t.Error("the new token was used before it was proved")
	}
	f.call(d, "token", values{"token": token("b")}, 200, "")
	f.call(d, "confirm", values{"code": f.code()}, 200, "")
	f.push(s, permit, kindAlert, nil, 200, "")
	if p, _ := f.apple.last(t); p.Token != token("b") {
		t.Error("the new token is not used")
	}
}

func TestProofsAreForOneRequest(t *testing.T) {
	f := setup(t)
	d := f.phone(token("a"))
	data, _ := json.Marshal(values{"call": "status", "challenge": f.challenge()})
	proof := d.Assert(t, data)
	f.do(request(paths["status"], d.KeyID, data, proof), 200, "")
	f.do(request(paths["status"], d.KeyID, data, proof), 400, "challenge")

	// An older signature that arrives late.
	first, _ := json.Marshal(values{"call": "status", "challenge": f.challenge()})
	late := d.Assert(t, first)
	f.call(d, "status", nil, 200, "")
	f.do(request(paths["status"], d.KeyID, first, late), 403, "proof")

	data, _ = json.Marshal(values{"call": "status", "challenge": f.challenge()})
	f.do(request(paths["revoke"], d.KeyID, data, d.Assert(t, data)), 400, "malformed")
	f.do(request(paths["status"], d.KeyID, data, f.authority.NewDevice(t, testApp).Assert(t, data)), 403, "proof")

	old := f.challenge()
	f.now = f.now.Add(challengeLife + 2*time.Second)
	data, _ = json.Marshal(values{"call": "status", "challenge": old})
	f.do(request(paths["status"], d.KeyID, data, d.Assert(t, data)), 400, "challenge")
	data, _ = json.Marshal(values{"call": "status", "challenge": setup(t).challenge()})
	f.do(request(paths["status"], d.KeyID, data, d.Assert(t, data)), 400, "challenge")
	d.AppID = "TEAM123456.dev.example.other"
	f.call(d, "status", nil, 403, "proof")
}

func TestBlockedServer(t *testing.T) {
	f := setup(t)
	s := newServer(t)
	permit := f.permit(f.phone(token("a")), s)
	if err := f.relay.Store.Block(t.Context(), s.public, true); err != nil {
		t.Fatal(err)
	}
	f.push(s, permit, kindAlert, nil, 403, "blocked")
}

func TestAddressLimit(t *testing.T) {
	f := setup(t)
	f.relay.ClientIPHeader = "X-Forwarded-For"
	ask := func(address string) int {
		req := httptest.NewRequest("GET", "/v1/challenge", nil)
		// A caller can write the first values itself; the proxy adds the last.
		req.Header.Set("X-Forwarded-For", rand.Text()+", "+address)
		w := httptest.NewRecorder()
		f.relay.ServeHTTP(w, req)
		return w.Code
	}
	for range 300 {
		if ask("2001:db8::1") != 200 {
			t.Fatal("refused too early")
		}
	}
	if ask("2001:db8::2") != 429 {
		t.Error("another address of the same network has a limit of its own")
	}
	if ask("2001:db8:0:1::1") != 200 || ask("192.0.2.1") != 200 {
		t.Error("another caller is refused")
	}
}

func TestMetricsHoldNoIdentities(t *testing.T) {
	f := setup(t)
	d, s := f.phone(token("a")), newServer(t)
	permit := f.permit(d, s)
	f.push(s, permit, kindAlert, values{"count": 1}, 200, "")
	f.push(newServer(t), permit, kindAlert, nil, 403, "signature")
	families, err := f.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, m := range families {
		all.WriteString(m.String() + "\n")
	}
	text := all.String()
	for _, secret := range []string{permit, token("a"), base64.StdEncoding.EncodeToString(s.public), "192.0.2.1"} {
		if strings.Contains(text, secret) {
			t.Errorf("%q is in the metrics", secret)
		}
	}
	for _, want := range []string{`value:"0.9.23"`, `value:"signature"`} {
		if !strings.Contains(text, want) {
			t.Errorf("%s is missing", want)
		}
	}
	if n := testutil.ToFloat64(f.relay.metrics.pushes.WithLabelValues("alert")); n != 1 {
		t.Errorf("%v pushes", n)
	}
	if problems, err := testutil.GatherAndLint(f.registry); err != nil || len(problems) > 0 {
		t.Errorf("%v %v", problems, err)
	}
}

func TestVersion(t *testing.T) {
	for agent, want := range map[string]string{
		"rafikid/0.9.23": "0.9.23", "rafikid/v0.9.23-4-gabc": "0.9.23", "rafikid/0.9.23 (x)": "0.9.23",
		"curl/8.0": "unknown", "": "unknown", "rafikid/1.2.3; evil": "unknown",
	} {
		if got := version(agent); got != want {
			t.Errorf("%q: %q", agent, got)
		}
	}
}
