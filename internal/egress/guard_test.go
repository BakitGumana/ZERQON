package egress

import (
	"net"
	"testing"
)

// Naming a target opens private space for it, never cloud metadata - even
// the endpoints that sit inside CGNAT or ULA ranges.
func TestNamedTargetNeverReachesMetadata(t *testing.T) {
	g, err := NewGuard()
	if err != nil {
		t.Fatal(err)
	}
	g.TargetHost("app.example.test")
	for _, ip := range []string{
		"169.254.169.254", "100.100.100.200", "::ffff:100.100.100.200",
		"168.63.129.16", "fd00:ec2::254", "fd20:ce::254",
	} {
		if err := g.CheckIP("app.example.test", net.ParseIP(ip)); err == nil {
			t.Errorf("%s must stay denied for a named target", ip)
		}
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.5", "100.64.0.9", "fd00::5", "::1"} {
		if err := g.CheckIP("app.example.test", net.ParseIP(ip)); err != nil {
			t.Errorf("%s must be allowed for a named target: %v", ip, err)
		}
		if err := g.CheckIP("other.example.test", net.ParseIP(ip)); err == nil {
			t.Errorf("%s must stay denied for a derived host", ip)
		}
	}
}
