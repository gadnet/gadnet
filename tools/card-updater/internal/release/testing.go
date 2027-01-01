package release

import (
	"crypto/x509"
	"net/http"
)

var testRoots *x509.CertPool

func UseTestServer(anchor []byte, roots *x509.CertPool) (restore func()) {
	oldAnchor, oldRoots := anchorPEM, testRoots
	anchorPEM, testRoots = anchor, roots
	return func() { anchorPEM, testRoots = oldAnchor, oldRoots }
}

func applyTestRoots(t *http.Transport) {
	if testRoots != nil {
		t.TLSClientConfig.RootCAs = testRoots
	}
}
