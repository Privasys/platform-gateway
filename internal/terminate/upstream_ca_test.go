package terminate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

// testCA makes a CA certificate, signed by parent or by itself.
func testCA(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

// testLeaf makes an enclave-style leaf: server authentication, plus an
// attestation extension as the runtimes add them (not critical).
func testLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "enclave"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"app.apps.example.org"},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65230, 4, 1}, Value: []byte{0xAA, 0xBB}},
		},
	}
	if ca == nil { // self-signed
		ca, caKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// In terminate mode the gateway opens its own connection to the enclave. It
// accepts the enclave's certificate only when it chains to the configured CA,
// and with no CA configured it accepts none.
func TestUpstreamCertificateMustChainToTheCA(t *testing.T) {
	root, rootKey := testCA(t, "fleet root", nil, nil)
	inter, interKey := testCA(t, "fleet intermediate", root, rootKey)
	other, otherKey := testCA(t, "someone else", nil, nil)

	pool := x509.NewCertPool()
	pool.AddCert(root)
	interPool := x509.NewCertPool()
	interPool.AddCert(inter)

	for name, tc := range map[string]struct {
		pool  *x509.CertPool
		chain [][]byte
		want  string // "" accepts
	}{
		"leaf and intermediate, root trusted": {pool, [][]byte{testLeaf(t, inter, interKey), inter.Raw}, ""},
		"leaf alone, intermediate trusted":    {interPool, [][]byte{testLeaf(t, inter, interKey)}, ""},
		"leaf alone, only the root trusted":   {pool, [][]byte{testLeaf(t, inter, interKey)}, "upstream chain invalid"},
		"leaf from another CA":                {pool, [][]byte{testLeaf(t, other, otherKey), other.Raw}, "upstream chain invalid"},
		"self-signed leaf":                    {pool, [][]byte{testLeaf(t, nil, nil)}, "upstream chain invalid"},
		"no CA configured":                    {nil, [][]byte{testLeaf(t, inter, interKey), inter.Raw}, "no upstream CA configured"},
		"no CA configured, self-signed":       {nil, [][]byte{testLeaf(t, nil, nil)}, "no upstream CA configured"},
		"no certificate":                      {pool, nil, "no certificate"},
	} {
		err := makeRATLSVerifier(tc.pool, false, &PolicyDoc{}, "app.apps.example.org")(tc.chain, nil)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: error = %v, want one containing %q", name, err, tc.want)
		}
	}
}
