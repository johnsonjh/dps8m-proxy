///////////////////////////////////////////////////////////////////////////////////////////////////
// DPS8M Proxy - hostkey_test.go
// Copyright (c) 2026-2027 Jeffrey H. Johnson
// Copyright (c) 2026-2027 The DPS8M Development Team
// SPDX-License-Identifier: MIT
// scspell-id: 06bb6a34-f061-11f1-b2e6-80ee73e9b8e7
///////////////////////////////////////////////////////////////////////////////////////////////////

// DPS8M Proxy
//
//nolint:godoclint,nolintlint
package main

///////////////////////////////////////////////////////////////////////////////////////////////////

import (
	"bytes"
	cryptorand "crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

///////////////////////////////////////////////////////////////////////////////////////////////////

func TestLoadOrCreateMLDSAHostKey(t *testing.T) { //nolint:paralleltest,tparallel,nolintlint
	keyPath := filepath.Join(t.TempDir(), "ssh_host_mldsa44_ed25519.key")

	signer, err := loadOrCreateHostKey(keyPath, "mldsa44-ed25519")
	if errors.Is(err, errors.ErrUnsupported) {
		t.Skipf("ML-DSA host keys are unavailable in this build: %v", err)
	}

	if err != nil {
		t.Fatalf("generate ML-DSA host key: %v", err)
	}

	if got := signer.PublicKey().Type(); got != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("generated host key type = %q, want %q",
			got, ssh.KeyAlgoMLDSA44Ed25519)
	}

	keyData, err := os.ReadFile(keyPath) //nolint:gosec,nolintlint
	if err != nil {
		t.Fatalf("read generated ML-DSA host key: %v", err)
	}

	block, _ := pem.Decode(keyData)
	if block == nil {
		t.Fatal("generated ML-DSA host key is not PEM encoded")
	}

	if block.Type != "OPENSSH PRIVATE KEY" {
		t.Fatalf("generated PEM block type = %q, want %q",
			block.Type, "OPENSSH PRIVATE KEY")
	}

	reloadedSigner, err := loadOrCreateHostKey(keyPath, "mldsa44-ed25519")
	if err != nil {
		t.Fatalf("reload ML-DSA host key: %v", err)
	}

	if !bytes.Equal(signer.PublicKey().Marshal(), reloadedSigner.PublicKey().Marshal()) {
		t.Fatal("reloaded ML-DSA host key does not match the generated key")
	}

	message := []byte("ML-DSA host-key persistence test")

	signature, err := signer.Sign(cryptorand.Reader, message)
	if err != nil {
		t.Fatalf("sign test message with generated ML-DSA key: %v", err)
	}

	err = reloadedSigner.PublicKey().Verify(message, signature)
	if err != nil {
		t.Fatalf("verify generated-key signature with reloaded host key: %v", err)
	}

	reloadedData, err := os.ReadFile(keyPath) //nolint:gosec,nolintlint
	if err != nil {
		t.Fatalf("read reloaded ML-DSA host key: %v", err)
	}

	if !bytes.Equal(keyData, reloadedData) {
		t.Fatal("loading an existing ML-DSA host key modified its file")
	}
}

///////////////////////////////////////////////////////////////////////////////////////////////////
// Local Variables:
// mode: go
// tab-width: 4
// fill-column: 100
// eval: (setq-local display-fill-column-indicator-column 100)
// eval: (display-fill-column-indicator-mode 1)
// End:
///////////////////////////////////////////////////////////////////////////////////////////////////
// vim: set ft=go noexpandtab tabstop=4 cc=100 :
///////////////////////////////////////////////////////////////////////////////////////////////////
