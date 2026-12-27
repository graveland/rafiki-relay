// SPDX-License-Identifier: Apache-2.0

package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

var ctx = context.Background()

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "a b?.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func phone(t *testing.T, s *Store, name string, now time.Time) []byte {
	t.Helper()
	must(t, s.PutDevice(ctx, Device{KeyID: []byte(name), PublicKey: []byte("p"), Token: "token-" + name}, now))
	return []byte(name)
}

func permit(t *testing.T, s *Store, key []byte, server string) string {
	t.Helper()
	id, err := s.PutPermit(ctx, key, []byte(server))
	must(t, err)
	return id
}

func TestTotalIsPerPhone(t *testing.T) {
	s, now := open(t), time.Now()
	a, b := phone(t, s, "a", now), phone(t, s, "b", now)
	ax, ay, bx := permit(t, s, a, "x"), permit(t, s, a, "y"), permit(t, s, b, "x")
	use := func(id string, count *int, want string) {
		t.Helper()
		got, err := s.Use(ctx, id, true, count, "1", now)
		must(t, err)
		total := "none"
		if got.Total != nil {
			total = fmt.Sprint(*got.Total)
		}
		if total != want {
			t.Errorf("want %s, got %s", want, total)
		}
	}
	n := func(i int) *int { return &i }
	use(ax, nil, "none")
	use(ax, n(3), "3")
	use(ay, n(1), "4")
	use(bx, n(7), "7")
	if got, err := s.Use(ctx, ax, false, nil, "1", now); err != nil || *got.Total != 4 {
		t.Errorf("a push without a say changed the number: %v", err)
	}
	use(ax, n(0), "1")
	use(ax, nil, "1")
	must(t, s.DeletePermit(ctx, b, ay)) // of another phone
	use(ax, n(2), "3")
	must(t, s.DeletePermit(ctx, a, ay))
	use(ax, n(2), "2")
	if _, err := s.Use(ctx, ay, true, nil, "", now); !errors.Is(err, ErrUnknown) {
		t.Errorf("got %v", err)
	}
}

func TestPermits(t *testing.T) {
	s := open(t)
	a := phone(t, s, "a", time.Now())
	if first, again := permit(t, s, a, "x"), permit(t, s, a, "x"); first != again {
		t.Error("asking again made another permit")
	}
	for i := 1; i < MaxPermits; i++ {
		permit(t, s, a, fmt.Sprint(i))
	}
	if _, err := s.PutPermit(ctx, a, []byte("more")); !errors.Is(err, ErrTooMany) {
		t.Errorf("got %v", err)
	}
	permit(t, s, a, "x")
	if _, err := s.PutPermit(ctx, []byte("nobody"), []byte("x")); err == nil {
		t.Error("a permit for a phone that does not exist")
	}
}

func TestCounterRisesOnce(t *testing.T) {
	s := open(t)
	a := phone(t, s, "a", time.Now())
	must(t, s.RaiseCounter(ctx, a, 2))
	for _, n := range []uint32{1, 2} {
		if err := s.RaiseCounter(ctx, a, n); !errors.Is(err, ErrCounter) {
			t.Errorf("%d: %v", n, err)
		}
	}
	must(t, s.RaiseCounter(ctx, a, 3))
}

func TestTokenMovesToTheNewKey(t *testing.T) {
	s, now := open(t), time.Now()
	old := phone(t, s, "old", now)
	id := permit(t, s, old, "x")
	must(t, s.PutDevice(ctx, Device{KeyID: []byte("new"), PublicKey: []byte("p"), Token: "token-old"}, now))
	if _, err := s.Device(ctx, old); !errors.Is(err, ErrUnknown) {
		t.Errorf("got %v", err)
	}
	if _, _, err := s.ServerKey(ctx, id); !errors.Is(err, ErrUnknown) {
		t.Errorf("the permit of the removed phone stayed: %v", err)
	}
}

func TestForgetTokenKeepsAPhoneThatCameBack(t *testing.T) {
	s, now := open(t), time.Now()
	a := phone(t, s, "a", now)
	if gone, err := s.ForgetToken(ctx, "token-a", now.Add(-time.Hour)); err != nil || gone {
		t.Fatalf("%v %v", gone, err)
	}
	if gone, err := s.ForgetToken(ctx, "token-a", now.Add(time.Second)); err != nil || !gone {
		t.Fatalf("%v %v", gone, err)
	}
	if _, err := s.Device(ctx, a); !errors.Is(err, ErrUnknown) {
		t.Errorf("got %v", err)
	}
}

func TestStats(t *testing.T) {
	s, now := open(t), time.Now()
	a, b := phone(t, s, "a", now), phone(t, s, "b", now)
	for i, use := range []struct {
		key    []byte
		server string
		days   int
	}{{a, "x", 0}, {b, "x", 0}, {a, "y", 5}, {a, "z", 20}, {a, "old", 40}} {
		_, err := s.Use(ctx, permit(t, s, use.key, use.server), true, nil, fmt.Sprint("v", i/2), now.AddDate(0, 0, -use.days))
		must(t, err)
	}
	permit(t, s, a, "never used")
	st, err := s.Stats(ctx, now)
	must(t, err)
	if got := fmt.Sprint(st); got != "{2 6 map[1:1 7:2 30:3] map[1:2 7:2 30:2] map[v0:1 v1:2]}" {
		t.Error(got)
	}
	for i := range 40 {
		_, err := s.Use(ctx, permit(t, s, b, fmt.Sprint(i)), true, nil, fmt.Sprint("made up ", i), now)
		must(t, err)
	}
	if st, err = s.Stats(ctx, now); err != nil || len(st.Versions) != 21 {
		t.Errorf("%d versions, %v", len(st.Versions), err)
	}
}

func TestBlock(t *testing.T) {
	s := open(t)
	id := permit(t, s, phone(t, s, "a", time.Now()), "x")
	for _, want := range []bool{true, true, false} {
		must(t, s.Block(ctx, []byte("x"), want))
		if key, blocked, err := s.ServerKey(ctx, id); err != nil || blocked != want || string(key) != "x" {
			t.Errorf("%s %v %v", key, blocked, err)
		}
	}
}
