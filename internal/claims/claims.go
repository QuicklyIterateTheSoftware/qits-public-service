// Package claims keeps the public claim table: which principal may claim
// which prefix. qits-deployments builds it from the services'
// .config/qits/public.yml and answers it at GET
// /deployments/api/public-claims (contract C2).
package claims

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// Claim is one granted prefix. Only Principal and Prefix decide anything here.
type Claim struct {
	Principal       string `json:"principal"`
	Application     string `json:"application,omitempty"`
	Environment     string `json:"environment,omitempty"`
	DeployedVersion string `json:"deployedVersion,omitempty"`
	Prefix          string `json:"prefix"`
}

// Refused is a declaration the table builder refused.
type Refused struct {
	Principal       string `json:"principal"`
	DeployedVersion string `json:"deployedVersion,omitempty"`
	Reason          string `json:"reason"`
}

// Table is the claim table.
type Table struct {
	Version int64     `json:"version"`
	Claims  []Claim   `json:"claims"`
	Refused []Refused `json:"refused,omitempty"`
}

// Holder is the principal granted exactly prefix, or "".
func (t *Table) Holder(prefix string) string {
	if t == nil {
		return ""
	}
	for _, c := range t.Claims {
		if c.Prefix == prefix {
			return c.Principal
		}
	}
	return ""
}

// Granted tells whether the table gives prefix to principal.
func (t *Table) Granted(principal, prefix string) bool {
	return t.Holder(prefix) == principal && principal != ""
}

// Client reads the table from qits-deployments.
type Client struct {
	// URL is the table's address.
	URL string
	// HTTP is the client; its transport adds the service's bearer
	// (httpx.NewClient).
	HTTP *http.Client
}

// ErrNotModified is Fetch's answer to a 304.
var ErrNotModified = errors.New("claims: not modified")

// Fetch reads the table. With etag it asks If-None-Match and answers
// ErrNotModified on a 304. It returns the table and its ETag.
func (c *Client) Fetch(ctx context.Context, etag string) (*Table, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/json")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	client := c.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNotModified:
		return nil, etag, ErrNotModified
	case http.StatusOK:
	default:
		return nil, "", fmt.Errorf("claims: GET %s answered %d", req.URL.Redacted(), res.StatusCode)
	}
	var t Table
	if err := json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&t); err != nil {
		return nil, "", fmt.Errorf("claims: the table is not JSON: %w", err)
	}
	return &t, res.Header.Get("ETag"), nil
}

// Keeper holds the newest table: fetched at boot, every Interval with its
// ETag, and on demand at most once per MinGap.
type Keeper struct {
	Client   *Client
	Interval time.Duration
	MinGap   time.Duration
	Log      *slog.Logger
	// OnChange is called after a new table replaces the old one.
	OnChange func(old, new *Table)

	mu      sync.Mutex
	table   *Table
	etag    string
	last    time.Time
	failing bool
	fetch   sync.Mutex
}

// Table is the table held, or nil before the first good fetch.
func (k *Keeper) Table() *Table {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.table
}

// Ready is nil once a table is held: a readiness check.
func (k *Keeper) Ready() error {
	if k.Table() == nil {
		return errors.New("no public claim table yet")
	}
	return nil
}

// Refresh fetches the table unless the last fetch was less than MinGap ago.
func (k *Keeper) Refresh(ctx context.Context) error {
	k.fetch.Lock()
	defer k.fetch.Unlock()
	k.mu.Lock()
	gap := k.MinGap
	if gap <= 0 {
		gap = time.Second
	}
	if time.Since(k.last) < gap && k.table != nil {
		k.mu.Unlock()
		return nil
	}
	etag := k.etag
	k.mu.Unlock()
	return k.poll(ctx, etag)
}

func (k *Keeper) poll(ctx context.Context, etag string) error {
	t, tag, err := k.Client.Fetch(ctx, etag)
	k.mu.Lock()
	k.last = time.Now()
	if errors.Is(err, ErrNotModified) {
		k.mu.Unlock()
		return nil
	}
	if err != nil {
		k.mu.Unlock()
		return err
	}
	old := k.table
	k.table, k.etag = t, tag
	k.mu.Unlock()
	if k.OnChange != nil && (old == nil || old.Version != t.Version || !sameClaims(old, t)) {
		k.OnChange(old, t)
	}
	return nil
}

func sameClaims(a, b *Table) bool {
	if len(a.Claims) != len(b.Claims) {
		return false
	}
	for i := range a.Claims {
		if a.Claims[i].Principal != b.Claims[i].Principal || a.Claims[i].Prefix != b.Claims[i].Prefix {
			return false
		}
	}
	return true
}

// Run polls until ctx ends: every second until the first table, then every
// Interval (default 15 s). It logs one warning per run of failures.
func (k *Keeper) Run(ctx context.Context) {
	interval := k.Interval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	for {
		k.fetch.Lock()
		k.mu.Lock()
		etag := k.etag
		k.mu.Unlock()
		err := k.poll(ctx, etag)
		k.fetch.Unlock()
		k.report(err)
		wait := interval
		if k.Table() == nil {
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (k *Keeper) report(err error) {
	log := k.Log
	if log == nil {
		log = slog.Default()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	switch {
	case err == nil && k.failing:
		k.failing = false
		log.Info("the public claim table can be read again")
	case err != nil && !k.failing:
		k.failing = true
		log.Warn("the public claim table could not be read; keeping the one held. Said once until a read succeeds.",
			"error", err, "held", k.table != nil)
	}
}
