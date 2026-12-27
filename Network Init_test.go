/*
File Name:  Network Init_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/protocol"
)

// testLogLines records the log lines of the backend. It returns a function that returns the lines of a function of the code so far.
func testLogLines(backend *Backend) (lines func(function string) []string) {
	var lock sync.Mutex
	var logged [][2]string

	backend.Filters.LogError = func(function, format string, v ...interface{}) {
		// The values of the line arrive as one slice.
		if len(v) == 1 {
			if values, ok := v[0].([]interface{}); ok {
				v = values
			}
		}

		lock.Lock()
		logged = append(logged, [2]string{function, fmt.Sprintf(format, v...)})
		lock.Unlock()
	}

	return func(function string) (lines []string) {
		lock.Lock()
		defer lock.Unlock()

		for _, line := range logged {
			if line[0] == function {
				lines = append(lines, line[1])
			}
		}
		return lines
	}
}

// TestIPVersionListen initializes the network of a backend with the loopback addresses of IPv4 and IPv6 in the setting Listen.
// It listens on the address of each IP version that the setting IPVersion names, and reports the listen feature of it. The address of the other version is logged and skipped.
func TestIPVersionListen(t *testing.T) {
	if socket, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback}); err != nil {
		t.Skip("the host has no IPv6 loopback address")
	} else {
		socket.Close()
	}

	feature4, feature6 := byte(1<<protocol.FeatureIPv4Listen), byte(1<<protocol.FeatureIPv6Listen)

	tests := []struct {
		version  int
		listen4  bool   // Whether it listens on the IPv4 address.
		listen6  bool   // Whether it listens on the IPv6 address.
		features byte   // Features that the backend reports.
		skipped  string // Address that is logged as skipped.
	}{
		{0, true, true, feature4 | feature6, ""},
		{4, true, false, feature4, "[::1]:0"},
		{6, false, true, feature6, "127.0.0.1:0"},
	}

	for _, test := range tests {
		t.Run(fmt.Sprintf("IPVersion %d", test.version), func(t *testing.T) {
			var lines func(function string) []string

			backend, status, err := testBackendInit(t, func(backend *Backend) {
				backend.Config.Listen, backend.Config.IPVersion = []string{"127.0.0.1:0", "[::1]:0"}, test.version
				lines = testLogLines(backend)
			})
			if status != ExitSuccess || err != nil {
				t.Fatalf("status %d and error %v, expected the status %d", status, err, ExitSuccess)
			}

			networks4, networks6 := backend.GetNetworks(4), backend.GetNetworks(6)
			if listen4, listen6 := len(networks4) == 1 && networks4[0].address.IP.Equal(net.IPv4(127, 0, 0, 1)), len(networks6) == 1 && networks6[0].address.IP.Equal(net.IPv6loopback); len(networks4) > 1 || len(networks6) > 1 || listen4 != test.listen4 || listen6 != test.listen6 {
				t.Errorf("%d networks for IPv4 and %d for IPv6: listens on the IPv4 address %t and on the IPv6 address %t, expected %t and %t", len(networks4), len(networks6), listen4, listen6, test.listen4, test.listen6)
			}

			// A network counts for the features once it listens.
			deadline := time.Now().Add(testProxyWait)
			for backend.FeatureSupport() != test.features && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if backend.FeatureSupport() != test.features {
				t.Errorf("features %08b, expected %08b", backend.FeatureSupport(), test.features)
			}

			var expected []string
			if test.skipped != "" {
				expected = []string{fmt.Sprintf("listen address '%s' is skipped: the setting IPVersion is %d\n", test.skipped, test.version)}
			}
			if logged := lines("initNetwork"); !slices.Equal(logged, expected) {
				t.Errorf("log lines %q, expected %q", logged, expected)
			}
		})
	}
}

// TestIPVersionAdapters starts the listeners for the addresses of a network adapter, one IPv4 and one IPv6 address. The host has neither, so that listening on them fails and is logged.
// With the setting IPVersion 4 and 6, listening is tried on the address of that IP version only.
func TestIPVersionAdapters(t *testing.T) {
	address4, address6 := net.IPv4(192, 0, 2, 1), net.ParseIP("2001:db8::1")
	addresses := []net.Addr{&net.IPNet{IP: address4, Mask: net.CIDRMask(24, 32)}, &net.IPNet{IP: address6, Mask: net.CIDRMask(64, 128)}}

	tests := []struct {
		version int
		tried   []net.IP // Addresses that listening is tried on.
	}{
		{0, []net.IP{address4, address6}},
		{4, []net.IP{address4}},
		{6, []net.IP{address6}},
	}

	for _, test := range tests {
		t.Run(fmt.Sprintf("IPVersion %d", test.version), func(t *testing.T) {
			backend, _ := testBackendLoopback(t)
			backend.networks.ipListen = NewIPList()
			backend.Config.IPVersion = test.version
			lines := testLogLines(backend)

			if networks := backend.networks.InterfaceStart(net.Interface{Name: "test"}, addresses); len(networks) != 0 {
				t.Fatalf("listens on %d addresses that the host does not have", len(networks))
			}

			logged := lines("networks.InterfaceStart")
			if len(logged) != len(test.tried) {
				t.Fatalf("listening was tried on %d addresses, expected %d: %q", len(logged), len(test.tried), logged)
			}
			for n, address := range test.tried {
				if !strings.Contains(logged[n], "'"+address.String()+"'") {
					t.Errorf("listening was tried with %q, expected on the address %s", logged[n], address)
				}
			}
		})
	}
}

// TestIPVersionInvalid initializes the network of a backend with a value of the setting IPVersion other than 0, 4 and 6. It returns the status of a config that does not parse, and the backend has no network.
func TestIPVersionInvalid(t *testing.T) {
	for _, version := range []int{-1, 1, 5, 46, 64} {
		t.Run(fmt.Sprintf("IPVersion %d", version), func(t *testing.T) {
			backend, status, err := testBackendInit(t, func(backend *Backend) {
				backend.Config.Listen, backend.Config.IPVersion = []string{"127.0.0.1:0"}, version
			})

			if status != ExitErrorConfigParse || err == nil || err.Error() != "IPVersion must be 0, 4 or 6" {
				t.Errorf("status %d and error %v, expected the status %d and the error %q", status, err, ExitErrorConfigParse, "IPVersion must be 0, 4 or 6")
			}
			if len(backend.GetNetworks(4)) != 0 || len(backend.GetNetworks(6)) != 0 || backend.FeatureSupport() != 0 {
				t.Errorf("the backend has a network: %d for IPv4, %d for IPv6, features %08b", len(backend.GetNetworks(4)), len(backend.GetNetworks(6)), backend.FeatureSupport())
			}
		})
	}
}
