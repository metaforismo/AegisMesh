package peeraddr

import (
	"slices"
	"testing"

	"github.com/metaforismo/aegismesh/internal/sensor"
)

func TestParse(t *testing.T) {
	for source, want := range map[string]string{
		"192.0.2.1": "192.0.2.1", "::ffff:192.0.2.1": "192.0.2.1", "2001:DB8::1": "2001:db8::1", "[2001:db8::1]": "2001:db8::1",
		"": "", "host.test": "", "192.0.2.1:44": "", "[2001:db8::1]:44": "", "fe80::1%en0": "", "[fe80::1%en0]": "",
		"[192.0.2.1]": "", "[2001:db8::1": "", "192.0.2.1 src=203.0.113.9": "", "010.0.0.1": "",
	} {
		addr, ok := Parse(source)
		if got := addr.String(); ok != (want != "") || ok && got != want {
			t.Errorf("Parse(%q) = %s %t, want %q", source, got, ok, want)
		}
	}
	// What the sensors store for a real IPv6 connection.
	if addr, ok := Parse(sensor.PeerHost("[2001:db8::7]:50123")); !ok || addr.String() != "2001:db8::7" {
		t.Fatalf("stored IPv6 peer: %s %t", addr, ok)
	}
}

func TestNonGlobal(t *testing.T) {
	for source, want := range map[string]string{
		"127.0.0.1": Loopback, "127.8.8.8": Loopback, "::1": Loopback, "::ffff:127.0.0.1": Loopback,
		"10.1.2.3": Private, "172.16.0.1": Private, "192.168.1.1": Private, "fd00::1": Private,
		"169.254.169.254": LinkLocal, "fe80::1": LinkLocal, "224.0.0.1": Multicast, "ff02::1": Multicast,
		"0.0.0.0": Unspecified, "::": Unspecified, "0.1.2.3": Reserved, "100.64.0.1": Shared, "100.127.255.255": Shared,
		"192.0.0.8": Reserved, "198.18.0.1": Reserved, "198.19.255.255": Reserved, "240.0.0.1": Reserved, "255.255.255.255": Reserved,
		"100::1": Reserved, "fec0::1": Reserved, "64:ff9b:1::1": Reserved, "::7f00:1": Reserved,
		"8.8.8.8": "", "100.128.0.1": "", "172.32.0.1": "", "2606:4700::1111": "", "192.0.2.1": "", "2001:db8::1": "",
	} {
		addr, ok := Parse(source)
		if !ok {
			t.Fatal(source)
		}
		got := NonGlobal(addr)
		if got != want {
			t.Errorf("NonGlobal(%s) = %q, want %q", source, got, want)
		}
		if got != "" && !slices.Contains(Reasons(), got) {
			t.Errorf("%q is not listed", got)
		}
	}
	for source, want := range map[string]bool{"192.0.2.1": true, "198.51.100.9": true, "203.0.113.200": true, "2001:db8:1::1": true, "3fff::1": true, "8.8.8.8": false, "2001:db9::1": false} {
		if addr, _ := Parse(source); Documentation(addr) != want {
			t.Errorf("Documentation(%s) != %t", source, want)
		}
	}
}
