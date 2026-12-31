// Package api defines the wire types and the HTTP plumbing shared by the
// broker and the custodian.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/aks3090/weightlease/internal/attest"
	"github.com/aks3090/weightlease/internal/check"
	"github.com/aks3090/weightlease/internal/policy"
	"github.com/aks3090/weightlease/internal/sign"
)

// Record is one ledger entry. Exactly one field is set.
type Record struct {
	Statement *sign.Statement `json:"statement,omitempty"`
	Lease     *Lease          `json:"lease,omitempty"`
	Custody   *Custody        `json:"custody,omitempty"`
	Witness   []byte          `json:"witness,omitempty"` // a platform checkpoint the custodian accepted
}

// Lease is the audit record of one key release.
type Lease struct {
	ID            string    `json:"id"`
	ModelID       string    `json:"model_id"`
	KeyID         string    `json:"key_id"`
	PolicyVersion uint64    `json:"policy_version"`
	ChipID        string    `json:"chip_id"`
	Measurement   string    `json:"measurement"`
	GPUs          []string  `json:"gpus"`
	Binding       string    `json:"binding"` // REPORT_DATA: commits to both nonces and the session key
	TTLSeconds    int       `json:"ttl_seconds"`
	IssuedAt      time.Time `json:"issued_at"`
}

// Custody is the customer's own record of releasing its share.
type Custody struct {
	LeaseID    string `json:"lease_id"`
	RecordHash string `json:"record_hash"`
	Checkpoint []byte `json:"checkpoint"`
}

func NewLease(m *policy.Model, c *attest.Claims, now time.Time) *Lease {
	id := make([]byte, 16)
	rand.Read(id)
	l := &Lease{
		ID: hex.EncodeToString(id), ModelID: m.ModelID, KeyID: m.KeyID, PolicyVersion: m.Version,
		ChipID: c.ChipID, Measurement: c.Measurement, Binding: c.Binding,
		TTLSeconds: m.TTLSeconds, IssuedAt: now.UTC(),
	}
	for _, g := range c.GPUs {
		l.GPUs = append(l.GPUs, g.DeviceID)
	}
	return l
}

func RecordHash(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type Challenge struct {
	Nonce []byte `json:"nonce"`
}

type LogProof struct {
	Index      int64       `json:"index"`
	Checkpoint []byte      `json:"checkpoint"`
	Hashes     []tlog.Hash `json:"hashes"`
}

type ReleaseRequest struct {
	Session  attest.Session  `json:"session"`
	Evidence attest.Evidence `json:"evidence"`
}

type ReleaseResponse struct {
	Record      []byte   `json:"record"`
	SealedShare []byte   `json:"sealed_share"`
	Proof       LogProof `json:"proof"`
}

type CustodyRequest struct {
	ReleaseRequest
	Record []byte   `json:"record"`
	Proof  LogProof `json:"proof"`
}

type CustodyResponse struct {
	SealedShare []byte `json:"sealed_share"`
}

type Ack struct {
	Index     int64 `json:"index"`
	Duplicate bool  `json:"duplicate,omitempty"` // already in force; Index is unset
}

// Metrics separates denials from errors: refusing a bad request is the service
// working, so only errors spend error budget.
type Metrics struct {
	Registry  *prometheus.Registry
	decisions *prometheus.CounterVec
	latency   prometheus.Histogram
}

func NewMetrics(service string) *Metrics {
	labels := prometheus.Labels{"service": service}
	m := &Metrics{
		Registry: prometheus.NewRegistry(),
		decisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "weightlease_decisions_total", Help: "Release decisions by outcome and deciding check.", ConstLabels: labels,
		}, []string{"outcome", "check"}),
		latency: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name: "weightlease_release_seconds", Help: "Latency of successful releases.", ConstLabels: labels,
			Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5},
		}),
	}
	m.Registry.MustRegister(m.decisions, m.latency)
	return m
}

func (m *Metrics) Observe(start time.Time, err error) {
	switch c := check.Of(err); {
	case err == nil:
		m.decisions.WithLabelValues("released", "").Inc()
		m.latency.Observe(time.Since(start).Seconds())
	case c != "":
		m.decisions.WithLabelValues("denied", string(c)).Inc()
	default:
		m.decisions.WithLabelValues("error", "").Inc()
	}
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.Registry, promhttp.HandlerOpts{})
}

const maxBody = 1 << 20

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// Handle adapts a typed function to HTTP. Denials are 403 with the deciding
// check. Everything else is an opaque 503, so internal errors do not leak.
func Handle[Req, Resp any](f func(context.Context, *Req) (*Resp, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		req := new(Req)
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(req); err != nil {
				reply(w, http.StatusBadRequest, map[string]string{"error": "malformed request"})
				return
			}
		}
		resp, err := f(r.Context(), req)
		var d *check.Denied
		switch {
		case err == nil:
			reply(w, http.StatusOK, resp)
		case errors.As(err, &d):
			slog.Info("denied", "path", r.URL.Path, "check", d.Check, "reason", d.Reason)
			reply(w, http.StatusForbidden, d)
		default:
			slog.Error("request failed", "path", r.URL.Path, "err", err)
			reply(w, http.StatusServiceUnavailable, map[string]string{"error": "temporarily unavailable"})
		}
	}
}

// Client calls one service.
type Client struct {
	Base string
	HTTP *http.Client
}

func NewClient(base string) *Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = 256
	return &Client{Base: base, HTTP: &http.Client{Timeout: 5 * time.Second, Transport: t}}
}

// Call sends in as a POST, or a GET when in is nil, and decodes into out.
func (c *Client) Call(ctx context.Context, path string, in, out any) error {
	method, body := http.MethodGet, io.Reader(nil)
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		method, body = http.MethodPost, bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusForbidden {
		var d check.Denied
		if json.Unmarshal(b, &d) == nil && d.Check != "" {
			return &d
		}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	return json.Unmarshal(b, out)
}

// Consistency lets a Client act as the custodian's view of the broker's log.
func (c *Client) Consistency(ctx context.Context, old, size int64) (tlog.TreeProof, error) {
	var p tlog.TreeProof
	err := c.Call(ctx, fmt.Sprintf("/v1/log/consistency?old=%d&size=%d", old, size), nil, &p)
	return p, err
}

// Serve runs h on a loopback port until stop is called.
func Serve(h http.Handler) (base string, stop func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second}
	go srv.Serve(ln)
	return "http://" + ln.Addr().String(), func() { srv.Close() }, nil
}
