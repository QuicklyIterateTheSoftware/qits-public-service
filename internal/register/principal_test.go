package register_test

import (
	"crypto/x509"
	"testing"

	"qits.wohlben.eu/qits-public-service/internal/register"
	"qits.wohlben.eu/qits-public-service/internal/testpki"
)

func TestPrincipal(t *testing.T) {
	ca := testpki.NewCA(t, "test")
	cases := []struct {
		uris []string
		want string
		ok   bool
	}{
		{[]string{"urn:qits:principal:application:qits-x"}, "application:qits-x", true},
		{[]string{"urn:qits:principal:project:p"}, "project:p", false},
		{[]string{"urn:qits:principal:application:a", "urn:qits:principal:application:b"}, "", false},
		{[]string{"urn:other:application:a"}, "", false},
		{nil, "", false},
		{[]string{"urn:qits:principal:application:"}, "", false},
	}
	for _, c := range cases {
		cert := ca.Issue(t, testpki.Spec{URIs: c.uris, EKU: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
		got, err := register.Principal(cert.Leaf)
		if (err == nil) != c.ok || (c.ok && got != c.want) {
			t.Errorf("%v: %q %v", c.uris, got, err)
		}
	}
}
