// SPDX-License-Identifier: Apache-2.0

package relay

import (
	"context"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"go.graveland.dev/rafiki-relay/internal/store"
)

// The metrics hold totals only. No label names a key, a phone or an address.
type metrics struct {
	requests *prometheus.CounterVec
	pushes   *prometheus.CounterVec
	apple    *prometheus.HistogramVec
	gone     prometheus.Counter
}

func newMetrics(r prometheus.Registerer, st *store.Store) *metrics {
	m := &metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rafiki_relay_requests_total", Help: "Requests by call and outcome: ok, or the error code.",
		}, []string{"call", "outcome"}),
		pushes: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "rafiki_relay_pushes_total", Help: "Pushes that Apple accepted, by kind.",
		}, []string{"kind"}),
		apple: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "rafiki_relay_apple_seconds", Help: "Duration of requests to Apple by its answer.",
			Buckets: []float64{.05, .1, .25, .5, 1, 2.5, 5, 15},
		}, []string{"answer"}),
		gone: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "rafiki_relay_phones_gone_total", Help: "Phones removed because Apple no longer knows their token.",
		}),
	}
	r.MustRegister(m.requests, m.pushes, m.apple, m.gone, &totals{st})
	return m
}

// totals reads the database when the metrics are read.
type totals struct{ st *store.Store }

var (
	descPhones   = prometheus.NewDesc("rafiki_relay_phones", "Registered phones.", nil, nil)
	descPermits  = prometheus.NewDesc("rafiki_relay_permits", "Permits.", nil, nil)
	descServers  = prometheus.NewDesc("rafiki_relay_active_servers", "Server keys that pushed within the last days.", []string{"days"}, nil)
	descActive   = prometheus.NewDesc("rafiki_relay_active_phones", "Phones that were pushed to within the last days.", []string{"days"}, nil)
	descVersions = prometheus.NewDesc("rafiki_relay_server_versions", "Server keys of the last 30 days by rafiki version.", []string{"version"}, nil)
	descUp       = prometheus.NewDesc("rafiki_relay_database_up", "Whether the totals could be read.", nil, nil)
)

func (t *totals) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{descPhones, descPermits, descServers, descActive, descVersions, descUp} {
		ch <- d
	}
}

func (t *totals) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	gauge := func(d *prometheus.Desc, n int, labels ...string) {
		ch <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, float64(n), labels...)
	}
	st, err := t.st.Stats(ctx, time.Now())
	if err != nil {
		gauge(descUp, 0)
		return
	}
	gauge(descUp, 1)
	gauge(descPhones, st.Devices)
	gauge(descPermits, st.Permits)
	for days, n := range st.ActiveServers {
		gauge(descServers, n, strconv.Itoa(days))
	}
	for days, n := range st.ActivePhones {
		gauge(descActive, n, strconv.Itoa(days))
	}
	for version, n := range st.Versions {
		gauge(descVersions, n, version)
	}
}
