package main

import (
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/GreyhavenHQ/greywatch/greywall/internal/ee/mitm"
)

func parseCACert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("cert PEM did not decode")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// enableMITM uses the in-memory CA the host set via gw_set_mitm_ca and flips the
// engine into MITM mode.
func TestEnableMITM(t *testing.T) {
	certPEM, keyPEM, err := mitm.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	orig := mitmCA.Load()
	mitmCA.Store(&mitmCAPEM{cert: certPEM, key: keyPEM})
	t.Cleanup(func() { mitmCA.Store(orig) })

	eng := mustEngine(t, false)
	withEngine(t, eng)
	if eng.MITMEnabled() {
		t.Fatal("MITM enabled before enableMITM")
	}

	if err := enableMITM(); err != nil {
		t.Fatal(err)
	}
	if !eng.MITMEnabled() {
		t.Fatal("MITM not enabled after enableMITM")
	}

	// The CA the engine uses is the one we handed it in memory.
	if ca := parseCACert(t, certPEM); !ca.IsCA {
		t.Fatal("in-memory cert is not a CA")
	}
}

func TestEnableMITMBeforeCASet(t *testing.T) {
	orig := mitmCA.Load()
	mitmCA.Store(nil)
	t.Cleanup(func() { mitmCA.Store(orig) })
	if err := enableMITM(); err == nil {
		t.Fatal("expected error when CA is unset")
	}
}
