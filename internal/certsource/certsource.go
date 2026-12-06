// Package certsource gives the public listener its certificate.
//
// CertSource has the shape of qits-integrations-golib tlsserve.CertSource
// (qits-3260), so the qits-3258 package tlscert can replace FileSource with no
// change to the listener. When tlsserve is on the library's main, this package
// goes there.
package certsource

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// CertSource hands the TLS stack the certificate to present. It fits
// tls.Config.GetCertificate.
type CertSource interface {
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
}

// ErrNoCertificate is what GetCertificate answers before the first good load.
var ErrNoCertificate = errors.New("certsource: no certificate loaded yet")

// FileSource reads a PEM certificate chain and key from two files and reloads
// them when either file changes. It checks every Interval (default 1 min). A
// failed load keeps the pair it holds.
type FileSource struct {
	CertFile string
	KeyFile  string
	Interval time.Duration
	Log      *slog.Logger

	mu      sync.RWMutex
	cert    *tls.Certificate
	stamp   string
	failing bool
}

// NewFileSource returns a FileSource for the two files. Call Load once, then
// Run.
func NewFileSource(certFile, keyFile string) *FileSource {
	return &FileSource{CertFile: certFile, KeyFile: keyFile, Interval: time.Minute, Log: slog.Default()}
}

// GetCertificate answers the pair held.
func (s *FileSource) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cert == nil {
		return nil, ErrNoCertificate
	}
	return s.cert, nil
}

// Ready is nil once a pair is held: a readiness check.
func (s *FileSource) Ready() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cert == nil {
		return ErrNoCertificate
	}
	return nil
}

// Leaf is the certificate held, or nil.
func (s *FileSource) Leaf() *x509.Certificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cert == nil {
		return nil
	}
	return s.cert.Leaf
}

// Load reads the files when they changed since the last good load. It
// returns whether it loaded a new pair.
func (s *FileSource) Load() (bool, error) {
	stamp, err := s.stampNow()
	if err != nil {
		return false, err
	}
	s.mu.RLock()
	same := stamp == s.stamp && s.cert != nil
	s.mu.RUnlock()
	if same {
		return false, nil
	}
	pair, err := tls.LoadX509KeyPair(s.CertFile, s.KeyFile)
	if err != nil {
		return false, fmt.Errorf("certsource: %w", err)
	}
	s.mu.Lock()
	s.cert, s.stamp = &pair, stamp
	s.mu.Unlock()
	return true, nil
}

// stampNow names the files' current state: for each, the path it resolves
// to through any symlink (the certificate store swaps a `current` link to a
// new version directory), its inode, size and modification time. Size and
// time alone can match for two files written in the same instant.
func (s *FileSource) stampNow() (string, error) {
	var stamp string
	for _, f := range []string{s.CertFile, s.KeyFile} {
		real, err := filepath.EvalSymlinks(f)
		if err != nil {
			return "", fmt.Errorf("certsource: %w", err)
		}
		info, err := os.Stat(real)
		if err != nil {
			return "", fmt.Errorf("certsource: %w", err)
		}
		var inode uint64
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			inode = st.Ino
		}
		stamp += fmt.Sprintf("%s/%d/%d/%d;", real, inode, info.Size(), info.ModTime().UnixNano())
	}
	return stamp, nil
}

// Run reloads on change until stop closes. It logs one warning per run of
// failures, and each new certificate.
func (s *FileSource) Run(stop <-chan struct{}) {
	interval := s.Interval
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			s.reload()
		}
	}
}

func (s *FileSource) reload() {
	loaded, err := s.Load()
	log := s.Log
	if log == nil {
		log = slog.Default()
	}
	switch {
	case err != nil && !s.failing:
		s.failing = true
		log.Warn("the public certificate could not be read; keeping the one held. Said once until a read succeeds.",
			"cert", s.CertFile, "error", err)
	case err == nil:
		if s.failing {
			s.failing = false
			log.Info("the public certificate can be read again", "cert", s.CertFile)
		}
		if loaded {
			if leaf := s.Leaf(); leaf != nil {
				log.Info("loaded a new public certificate", "subject", leaf.Subject.String(), "notAfter", leaf.NotAfter)
			}
		}
	}
}
