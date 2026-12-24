package certs

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/tiepduong7c9/localdns/internal/token"
)

func TestLoadOrCreate(t *testing.T) {
	dir := t.TempDir()
	c1, fp1, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(fp1) != token.FingerprintLen {
		t.Fatalf("fingerprint length %d", len(fp1))
	}
	st, err := os.Stat(filepath.Join(dir, KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v, want 0600", st.Mode().Perm())
	}
	// Second call loads the same cert.
	c2, fp2, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fp1, fp2) || !bytes.Equal(c1.Certificate[0], c2.Certificate[0]) {
		t.Error("reload produced a different certificate")
	}
	// Only one file present → error, not silent regeneration.
	os.Remove(filepath.Join(dir, KeyFile))
	if _, _, err := LoadOrCreate(dir); err == nil {
		t.Error("expected error with missing key file")
	}
}

func TestPinnedClient(t *testing.T) {
	cert, fp, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", ServerConfig(cert))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	dial := func(pin []byte) error {
		c, err := tls.DialWithDialer(&net.Dialer{}, "tcp", ln.Addr().String(), PinnedClientConfig(pin))
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(fp); err != nil {
		t.Errorf("dial with correct pin: %v", err)
	}
	wrong := bytes.Clone(fp)
	wrong[0] ^= 0xff
	if err := dial(wrong); !errors.Is(err, ErrFingerprint) {
		t.Errorf("dial with wrong pin: %v, want ErrFingerprint", err)
	}
}
