/*
File Name:  Network Proxy_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// testProxyWait is the time a test waits for a datagram or an event that must arrive.
const testProxyWait = 5 * time.Second

// testProxy is a SOCKS5 proxy for tests. It serves UDP associations on the loopback addresses.
type testProxy struct {
	listen      string // Address to listen on.
	username    string // If set, the proxy requires this username and password.
	password    string
	version     byte // Protocol version in the reply to the authentication methods.
	versionUDP  byte // Protocol version in the reply to the UDP ASSOCIATE request.
	refuse      byte // Reply code to the UDP ASSOCIATE request. 0 accepts the request.
	unspecified bool // The reply names the relay address as all zeros.
	domain      bool // The reply names the relay address as a domain name.
	silent      bool // The proxy accepts the connection and sends nothing.

	listener net.Listener
	wait     sync.WaitGroup
	ended    chan struct{} // Receives a value each time the TCP connection of a client ended.

	sync.Mutex
	controls    []net.Conn        // TCP connections of the clients.
	relays      []*testProxyRelay // Relays of the associations, in the order they were requested.
	gotMethods  []byte            // Authentication methods offered by the last client.
	gotUsername string            // Username and password sent by the last client.
	gotPassword string
	gotRequest  []byte // UDP ASSOCIATE request of the last client.
}

// testProxyRelay forwards the datagrams of one association.
type testProxyRelay struct {
	client  *net.UDPConn  // Socket for the datagrams of the client. Its address is the relay address.
	remote4 *net.UDPConn  // Socket for the datagrams of remote peers via IPv4.
	remote6 *net.UDPConn  // Socket for the datagrams of remote peers via IPv6. It is nil if the host has no IPv6 loopback address.
	ended   chan struct{} // Closed when the association ended.

	sync.Mutex
	clientAddress *net.UDPAddr // Address the client sent its last datagram from.
}

// newTestProxy starts a proxy on a free port of 127.0.0.1. configure may change the settings of the proxy before it listens. The proxy is closed when the test ends.
func newTestProxy(t *testing.T, configure func(proxy *testProxy)) (proxy *testProxy) {
	proxy = &testProxy{listen: "127.0.0.1:0", version: proxyVersion, versionUDP: proxyVersion, ended: make(chan struct{}, 16)}
	if configure != nil {
		configure(proxy)
	}

	var err error
	if proxy.listener, err = net.Listen("tcp", proxy.listen); err != nil {
		t.Fatalf("test proxy listening on %s: %v", proxy.listen, err)
	}

	proxy.wait.Add(1)
	go func() {
		defer proxy.wait.Done()

		for {
			control, err := proxy.listener.Accept()
			if err != nil {
				return
			}

			proxy.Lock()
			proxy.controls = append(proxy.controls, control)
			proxy.Unlock()

			proxy.wait.Add(1)
			go func() {
				defer proxy.wait.Done()
				defer control.Close()
				proxy.serve(control)

				// After a failed handshake the proxy leaves it to the client to close the connection.
				io.Copy(io.Discard, control)

				select {
				case proxy.ended <- struct{}{}:
				default:
				}
			}()
		}
	}()

	t.Cleanup(proxy.close)

	return proxy
}

// url returns the proxy URL for a client, with the username and password that the proxy requires.
func (proxy *testProxy) url() string {
	address := url.URL{Scheme: "socks5", Host: proxy.listener.Addr().String()}
	if proxy.username != "" {
		address.User = url.UserPassword(proxy.username, proxy.password)
	}
	return address.String()
}

// close stops the proxy and ends all associations.
func (proxy *testProxy) close() {
	proxy.listener.Close()
	proxy.dropControls()
	proxy.wait.Wait()
}

// dropControls closes the TCP connections of all clients, which ends their associations.
func (proxy *testProxy) dropControls() {
	proxy.Lock()
	defer proxy.Unlock()

	for _, control := range proxy.controls {
		control.Close()
	}
	proxy.controls = nil
}

// relay waits for the association with the given number, counted from 0 in the order they were requested, and returns its relay.
func (proxy *testProxy) relay(t *testing.T, number int) (relay *testProxyRelay) {
	for deadline := time.Now().Add(testProxyWait); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		proxy.Lock()
		if number < len(proxy.relays) {
			relay = proxy.relays[number]
		}
		proxy.Unlock()

		if relay != nil {
			return relay
		}
	}

	t.Fatalf("test proxy has no association %d", number)
	return nil
}

// serve handles the TCP connection of a client: the handshake, and the association until the connection ends.
func (proxy *testProxy) serve(control net.Conn) {
	if proxy.silent {
		io.Copy(io.Discard, control)
		return
	}

	header := make([]byte, 2)
	if _, err := io.ReadFull(control, header); err != nil {
		return
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(control, methods); err != nil {
		return
	}

	proxy.Lock()
	proxy.gotMethods = methods
	proxy.Unlock()

	method := byte(proxyMethodNone)
	if proxy.username != "" {
		method = proxyMethodPassword
	}
	if !bytes.Contains(methods, []byte{method}) {
		control.Write([]byte{proxy.version, 0xFF})
		return
	}
	control.Write([]byte{proxy.version, method})

	if method == proxyMethodPassword {
		if _, err := io.ReadFull(control, header); err != nil {
			return
		}
		username := make([]byte, header[1])
		if _, err := io.ReadFull(control, username); err != nil {
			return
		}
		if _, err := io.ReadFull(control, header[:1]); err != nil {
			return
		}
		password := make([]byte, header[0])
		if _, err := io.ReadFull(control, password); err != nil {
			return
		}

		proxy.Lock()
		proxy.gotUsername, proxy.gotPassword = string(username), string(password)
		proxy.Unlock()

		if string(username) != proxy.username || string(password) != proxy.password {
			control.Write([]byte{proxyVersionPassword, 1})
			return
		}
		control.Write([]byte{proxyVersionPassword, 0})
	}

	request := make([]byte, 4)
	if _, err := io.ReadFull(control, request); err != nil {
		return
	}
	address := make([]byte, net.IPv4len+2)
	if request[3] == proxyAddressIPv6 {
		address = make([]byte, net.IPv6len+2)
	}
	if _, err := io.ReadFull(control, address); err != nil {
		return
	}

	proxy.Lock()
	proxy.gotRequest = append(request, address...)
	proxy.Unlock()

	if proxy.refuse != 0 {
		control.Write([]byte{proxy.versionUDP, proxy.refuse, 0, proxyAddressIPv4, 0, 0, 0, 0, 0, 0})
		return
	} else if proxy.domain {
		control.Write(append([]byte{proxy.versionUDP, 0, 0, proxyAddressDomain, 9}, "localhost\x00\x00"...))
		return
	}

	relay, err := proxy.newRelay(control.LocalAddr().(*net.TCPAddr).IP)
	if err != nil {
		control.Write([]byte{proxy.versionUDP, 1, 0, proxyAddressIPv4, 0, 0, 0, 0, 0, 0})
		return
	}
	defer relay.close()

	relayAddress := relay.client.LocalAddr().(*net.UDPAddr)
	reply := []byte{proxy.versionUDP, 0, 0, proxyAddressIPv4}
	if ip4 := relayAddress.IP.To4(); ip4 != nil {
		if proxy.unspecified {
			ip4 = net.IPv4zero.To4()
		}
		reply = append(reply, ip4...)
	} else {
		reply[3] = proxyAddressIPv6
		if proxy.unspecified {
			reply = append(reply, net.IPv6unspecified...)
		} else {
			reply = append(reply, relayAddress.IP...)
		}
	}
	control.Write(append(reply, byte(relayAddress.Port>>8), byte(relayAddress.Port)))

	// The association lasts as long as the TCP connection.
	io.Copy(io.Discard, control)
}

// newRelay opens the sockets of an association and starts forwarding. The relay address is a free port of the given IP address.
func (proxy *testProxy) newRelay(ip net.IP) (relay *testProxyRelay, err error) {
	relay = &testProxyRelay{ended: make(chan struct{})}

	if relay.client, err = net.ListenUDP("udp", &net.UDPAddr{IP: ip}); err != nil {
		return nil, err
	} else if relay.remote4, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
		relay.client.Close()
		return nil, err
	}
	relay.remote6, _ = net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})

	proxy.wait.Add(2)
	go func() {
		defer proxy.wait.Done()
		relay.forwardClient()
	}()
	go func() {
		defer proxy.wait.Done()
		relay.forwardRemote(relay.remote4)
	}()
	if relay.remote6 != nil {
		proxy.wait.Add(1)
		go func() {
			defer proxy.wait.Done()
			relay.forwardRemote(relay.remote6)
		}()
	}

	proxy.Lock()
	proxy.relays = append(proxy.relays, relay)
	proxy.Unlock()

	return relay, nil
}

// close closes the sockets of the relay.
func (relay *testProxyRelay) close() {
	relay.client.Close()
	relay.remote4.Close()
	if relay.remote6 != nil {
		relay.remote6.Close()
	}
	close(relay.ended)
}

// forwardClient forwards the datagrams of the client to the remote addresses that their headers name.
func (relay *testProxyRelay) forwardClient() {
	buffer := make([]byte, maxPacketSize)

	for {
		length, sender, err := relay.client.ReadFromUDP(buffer)
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			continue
		}

		relay.Lock()
		relay.clientAddress = sender
		relay.Unlock()

		if length >= proxyHeaderSizeIPv4 && buffer[3] == proxyAddressIPv4 {
			relay.remote4.WriteToUDP(buffer[proxyHeaderSizeIPv4:length], &net.UDPAddr{IP: buffer[4:8], Port: int(buffer[8])<<8 | int(buffer[9])})
		} else if length >= proxyHeaderSizeIPv6 && buffer[3] == proxyAddressIPv6 && relay.remote6 != nil {
			relay.remote6.WriteToUDP(buffer[proxyHeaderSizeIPv6:length], &net.UDPAddr{IP: buffer[4:20], Port: int(buffer[20])<<8 | int(buffer[21])})
		}
	}
}

// forwardRemote forwards the datagrams that arrive on the socket from remote addresses to the client, each with the header that names the remote address.
func (relay *testProxyRelay) forwardRemote(socket *net.UDPConn) {
	buffer := make([]byte, maxPacketSize)

	for {
		length, sender, err := socket.ReadFromUDP(buffer)
		if errors.Is(err, net.ErrClosed) {
			return
		} else if err != nil {
			continue
		}

		relay.Lock()
		clientAddress := relay.clientAddress
		relay.Unlock()

		if clientAddress == nil {
			continue
		}

		datagram := []byte{0, 0, 0, proxyAddressIPv4}
		if ip4 := sender.IP.To4(); ip4 != nil {
			datagram = append(datagram, ip4...)
		} else {
			datagram[3] = proxyAddressIPv6
			datagram = append(datagram, sender.IP...)
		}
		datagram = append(datagram, byte(sender.Port>>8), byte(sender.Port))

		relay.client.WriteToUDP(append(datagram, buffer[:length]...), clientAddress)
	}
}

// testProxyAssociate requests an association with the proxy at the URL. The association is closed when the test ends.
func testProxyAssociate(t *testing.T, proxyURL string, timeout time.Duration) (association *proxyAssociation, err error) {
	settings, err := parseProxyURL(proxyURL)
	if err != nil {
		t.Fatalf("parsing proxy URL: %v", err)
	}

	if association, err = proxyAssociate(settings, timeout); association != nil {
		t.Cleanup(association.close)
	}

	return association, err
}

// testProxyRoundTrip sends data from the client through the proxy to a socket that stands in for a remote peer, and back.
// It expects the remote socket to see the address of the proxy, and the client to see the address of the remote socket.
func testProxyRoundTrip(t *testing.T, association *proxyAssociation, relay *testProxyRelay, remoteIP net.IP) {
	relayRemote := relay.remote4
	if !IsIPv4(remoteIP) {
		relayRemote = relay.remote6
	}

	remote, err := net.ListenUDP("udp", &net.UDPAddr{IP: remoteIP})
	if err != nil {
		t.Fatalf("remote socket: %v", err)
	}
	defer remote.Close()
	remoteAddress := remote.LocalAddr().(*net.UDPAddr)

	if err = association.send(remoteAddress.IP, remoteAddress.Port, []byte("request")); err != nil {
		t.Fatalf("sending through the proxy: %v", err)
	}

	buffer := make([]byte, maxPacketSize)
	remote.SetReadDeadline(time.Now().Add(testProxyWait))
	length, sender, err := remote.ReadFromUDP(buffer)
	if err != nil {
		t.Fatalf("remote socket received nothing: %v", err)
	} else if string(buffer[:length]) != "request" {
		t.Errorf("remote socket received %q, expected %q", buffer[:length], "request")
	}
	if proxyPort := relayRemote.LocalAddr().(*net.UDPAddr).Port; sender.Port != proxyPort {
		t.Errorf("remote socket received the datagram from port %d, expected port %d of the proxy. The socket of the client has port %d.", sender.Port, proxyPort, association.socket.LocalAddr().(*net.UDPAddr).Port)
	}

	if _, err = remote.WriteToUDP([]byte("response"), sender); err != nil {
		t.Fatalf("remote socket sending: %v", err)
	}

	association.socket.SetReadDeadline(time.Now().Add(testProxyWait))
	data, from, err := association.receive(buffer)
	if err != nil {
		t.Fatalf("client received nothing: %v", err)
	} else if string(data) != "response" {
		t.Errorf("client received %q, expected %q", data, "response")
	}
	if !from.IP.Equal(remoteAddress.IP) || from.Port != remoteAddress.Port {
		t.Errorf("client received the datagram from %s, expected the remote socket %s", from, remoteAddress)
	}
}

// TestParseProxyURL parses valid and invalid proxy URLs. The error of an invalid URL must not contain the password.
func TestParseProxyURL(t *testing.T) {
	long := strings.Repeat("a", 256)

	tests := []struct {
		text     string
		expected *proxySettings // nil if the URL is invalid
	}{
		{"socks5://127.0.0.1:1080", &proxySettings{address: "127.0.0.1:1080"}},
		{"socks5://proxy.example:1", &proxySettings{address: "proxy.example:1"}},
		{"socks5://proxy.example:65535", &proxySettings{address: "proxy.example:65535"}},
		{"SOCKS5://proxy.example:1080", &proxySettings{address: "proxy.example:1080"}},
		{"socks5://[2001:db8::1]:1080", &proxySettings{address: "[2001:db8::1]:1080"}},
		{"socks5://user:secret@proxy.example:1080", &proxySettings{address: "proxy.example:1080", authenticate: true, username: "user", password: "secret"}},
		{"socks5://us%40er:se%3Acr%2Fet@proxy.example:1080", &proxySettings{address: "proxy.example:1080", authenticate: true, username: "us@er", password: "se:cr/et"}},
		{"socks5://" + long[:255] + ":" + long[:255] + "@proxy.example:1080", &proxySettings{address: "proxy.example:1080", authenticate: true, username: long[:255], password: long[:255]}},
		{"", nil},
		{"proxy.example:1080", nil},
		{"user:secret@proxy.example:1080", nil},
		{"http://user:secret@proxy.example:1080", nil},
		{"socks4://user:secret@proxy.example:1080", nil},
		{"socks5h://user:secret@proxy.example:1080", nil},
		{"socks5://user:secret@proxy.example", nil},
		{"socks5://user:secret@:1080", nil},
		{"socks5://user:secret@proxy.example:0", nil},
		{"socks5://user:secret@proxy.example:65536", nil},
		{"socks5://user:secret@proxy.example:port", nil},
		{"socks5://user@proxy.example:1080", nil},
		{"socks5://user:@proxy.example:1080", nil},
		{"socks5://:secret@proxy.example:1080", nil},
		{"socks5://@proxy.example:1080", nil},
		{"socks5://" + long + ":secret@proxy.example:1080", nil},
		{"socks5://user:secret" + long + "@proxy.example:1080", nil},
	}

	for _, test := range tests {
		settings, err := parseProxyURL(test.text)

		if test.expected == nil {
			if err == nil || settings != nil {
				t.Errorf("%q: settings %+v, error %v. Expected an error.", test.text, settings, err)
			} else if strings.Contains(err.Error(), "secret") {
				t.Errorf("%q: the error contains the password: %v", test.text, err)
			}
		} else if err != nil {
			t.Errorf("%q: error %v", test.text, err)
		} else if *settings != *test.expected {
			t.Errorf("%q: settings %+v, expected %+v", test.text, *settings, *test.expected)
		}
	}
}

// TestProxyAssociate requests an association and sends data through the proxy and back: without authentication, with username and password,
// with a proxy that names its relay address as all zeros, to an IPv6 address, and with a proxy that is reached via IPv6.
func TestProxyAssociate(t *testing.T) {
	requestIPv4 := []byte{proxyVersion, proxyCommandUDP, 0, proxyAddressIPv4, 0, 0, 0, 0, 0, 0}
	requestIPv6 := append([]byte{proxyVersion, proxyCommandUDP, 0, proxyAddressIPv6}, make([]byte, 18)...)

	// hasIPv6 reports whether the host has the IPv6 loopback address.
	hasIPv6 := func() bool {
		socket, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
		if err != nil {
			return false
		}
		socket.Close()
		return true
	}

	tests := []struct {
		name      string
		configure func(proxy *testProxy)
		remoteIP  net.IP
		methods   []byte // Authentication methods the client must offer.
		request   []byte // UDP ASSOCIATE request the client must send.
	}{
		{"no authentication", nil, net.IPv4(127, 0, 0, 1), []byte{proxyMethodNone}, requestIPv4},
		{"username and password", func(proxy *testProxy) { proxy.username, proxy.password = "us@er", "se:cr/et" }, net.IPv4(127, 0, 0, 1), []byte{proxyMethodPassword}, requestIPv4},
		{"relay address of all zeros", func(proxy *testProxy) { proxy.unspecified = true }, net.IPv4(127, 0, 0, 1), []byte{proxyMethodNone}, requestIPv4},
		{"remote IPv6 address", nil, net.IPv6loopback, []byte{proxyMethodNone}, requestIPv4},
		{"proxy via IPv6", func(proxy *testProxy) { proxy.listen = "[::1]:0" }, net.IPv4(127, 0, 0, 1), []byte{proxyMethodNone}, requestIPv6},
		{"proxy via IPv6, relay address of all zeros", func(proxy *testProxy) { proxy.listen, proxy.unspecified = "[::1]:0", true }, net.IPv6loopback, []byte{proxyMethodNone}, requestIPv6},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if strings.Contains(test.name, "IPv6") && !hasIPv6() {
				t.Skip("no IPv6 loopback address")
			}

			proxy := newTestProxy(t, test.configure)

			association, err := testProxyAssociate(t, proxy.url(), testProxyWait)
			if err != nil {
				t.Fatalf("association: %v", err)
			}

			testProxyRoundTrip(t, association, proxy.relay(t, 0), test.remoteIP)

			select {
			case <-association.ended:
				t.Errorf("the association ended while the TCP connection is open")
			default:
			}

			proxy.Lock()
			defer proxy.Unlock()

			if !bytes.Equal(proxy.gotMethods, test.methods) {
				t.Errorf("client offered the authentication methods %v, expected %v", proxy.gotMethods, test.methods)
			}
			if proxy.gotUsername != proxy.username || proxy.gotPassword != proxy.password {
				t.Errorf("client sent username %q and password %q, expected %q and %q", proxy.gotUsername, proxy.gotPassword, proxy.username, proxy.password)
			}
			if !bytes.Equal(proxy.gotRequest, test.request) {
				t.Errorf("client sent the request %v, expected %v", proxy.gotRequest, test.request)
			}
		})
	}
}

// TestProxyAssociateErrors expects an error and no association from a proxy that is unreachable, does not answer, is not a SOCKS5 proxy,
// does not accept the authentication, refuses the UDP ASSOCIATE request, or names a relay address that is not an IP address.
func TestProxyAssociateErrors(t *testing.T) {
	// A port that was just closed stands in for a proxy that is unreachable.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	unreachable := "socks5://" + listener.Addr().String()
	listener.Close()

	tests := []struct {
		name      string
		configure func(proxy *testProxy) // nil for the unreachable proxy
		userinfo  string                 // Username and password in the URL of the client.
		expected  string                 // Error text. If empty, the error is one of the network.
	}{
		{"unreachable", nil, "", ""},
		{"no answer", func(proxy *testProxy) { proxy.silent = true }, "", ""},
		{"not a SOCKS5 proxy", func(proxy *testProxy) { proxy.version = 4 }, "", "proxy is not a SOCKS5 proxy"},
		{"reply to the request is not SOCKS5", func(proxy *testProxy) { proxy.versionUDP = 4 }, "", "proxy is not a SOCKS5 proxy"},
		{"proxy requires a password, client has none", func(proxy *testProxy) { proxy.username, proxy.password = "user", "secret" }, "", "proxy does not accept the authentication method"},
		{"proxy without authentication, client has a password", nil, "user:secret@", "proxy does not accept the authentication method"},
		{"wrong password", func(proxy *testProxy) { proxy.username, proxy.password = "user", "secret" }, "user:secret1@", "proxy rejected username and password"},
		{"wrong username", func(proxy *testProxy) { proxy.username, proxy.password = "user", "secret" }, "user1:secret@", "proxy rejected username and password"},
		{"command not supported", func(proxy *testProxy) { proxy.refuse = 7 }, "", "proxy refused the UDP association: command not supported"},
		{"general failure", func(proxy *testProxy) { proxy.refuse = 1 }, "", "proxy refused the UDP association: general SOCKS server failure"},
		{"address type not supported", func(proxy *testProxy) { proxy.refuse = 8 }, "", "proxy refused the UDP association: address type not supported"},
		{"unknown reply code", func(proxy *testProxy) { proxy.refuse = 9 }, "", "proxy refused the UDP association: reply code 9"},
		{"relay address is a domain name", func(proxy *testProxy) { proxy.domain = true }, "", "proxy returned a relay address that is not an IP address"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var proxy *testProxy
			proxyURL := unreachable
			if test.name != "unreachable" {
				proxy = newTestProxy(t, test.configure)
				proxyURL = "socks5://" + test.userinfo + proxy.listener.Addr().String()
			}

			// The proxy that does not answer is given up on after the timeout.
			timeout := testProxyWait
			if test.name == "no answer" {
				timeout = 200 * time.Millisecond
			}

			started := time.Now()
			association, err := testProxyAssociate(t, proxyURL, timeout)

			if err == nil || association != nil {
				t.Fatalf("association %v, error %v. Expected an error.", association, err)
			} else if test.expected != "" && err.Error() != test.expected {
				t.Errorf("error %q, expected %q", err, test.expected)
			}

			if test.name == "no answer" {
				var netError net.Error
				if !errors.As(err, &netError) || !netError.Timeout() {
					t.Errorf("error %q, expected a timeout", err)
				}
				if elapsed := time.Since(started); elapsed < timeout || elapsed > testProxyWait {
					t.Errorf("gave up after %s, expected after %s", elapsed, timeout)
				}
			}

			// The client must have closed the TCP connection.
			if proxy != nil {
				select {
				case <-proxy.ended:
				case <-time.After(testProxyWait):
					t.Errorf("the client left the TCP connection open")
				}
			}
		})
	}
}

// TestProxyAssociationLasts expects the association to last longer than the time that was given for the connect and the handshake.
func TestProxyAssociationLasts(t *testing.T) {
	proxy := newTestProxy(t, nil)
	timeout := 200 * time.Millisecond

	association, err := testProxyAssociate(t, proxy.url(), timeout)
	if err != nil {
		t.Fatalf("association: %v", err)
	}

	time.Sleep(2 * timeout)

	select {
	case <-association.ended:
		t.Fatalf("the association ended")
	default:
	}

	testProxyRoundTrip(t, association, proxy.relay(t, 0), net.IPv4(127, 0, 0, 1))
}

// TestProxyAssociationEnds expects the association to end when the proxy closes the TCP connection, and the proxy to see the TCP connection end when the client closes the association.
// A receive that waits for a datagram returns with an error at the end, and sending returns an error from then on.
func TestProxyAssociationEnds(t *testing.T) {
	// expectEnd starts a receive, ends the association by calling end, and checks the above.
	expectEnd := func(t *testing.T, association *proxyAssociation, end func()) {
		received := make(chan error, 1)
		go func() {
			_, _, err := association.receive(make([]byte, maxPacketSize))
			received <- err
		}()

		end()

		select {
		case <-association.ended:
		case <-time.After(testProxyWait):
			t.Fatalf("the association did not end")
		}

		if err := association.send(net.IPv4(127, 0, 0, 1), 1, []byte("data")); err == nil {
			t.Errorf("sending after the association ended returned no error")
		}

		select {
		case err := <-received:
			if err == nil {
				t.Errorf("the receive returned no error")
			}
		case <-time.After(testProxyWait):
			t.Errorf("the receive did not return after the association ended")
		}
	}

	t.Run("proxy closes the TCP connection", func(t *testing.T) {
		proxy := newTestProxy(t, nil)

		association, err := testProxyAssociate(t, proxy.url(), testProxyWait)
		if err != nil {
			t.Fatalf("association: %v", err)
		}
		testProxyRoundTrip(t, association, proxy.relay(t, 0), net.IPv4(127, 0, 0, 1))

		expectEnd(t, association, proxy.dropControls)
	})

	t.Run("client closes the association", func(t *testing.T) {
		proxy := newTestProxy(t, nil)

		association, err := testProxyAssociate(t, proxy.url(), testProxyWait)
		if err != nil {
			t.Fatalf("association: %v", err)
		}
		relay := proxy.relay(t, 0)

		expectEnd(t, association, func() {
			association.close()
			association.close()
		})

		select {
		case <-relay.ended:
		case <-time.After(testProxyWait):
			t.Errorf("the proxy did not see the TCP connection end")
		}
	})
}

// testProxyAssociationRaw returns an association whose relay address is a plain UDP socket of the test: the test reads and writes the datagrams between the client and the proxy as they are.
func testProxyAssociationRaw(t *testing.T) (association *proxyAssociation, relay *net.UDPConn) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("relay socket: %v", err)
	}
	t.Cleanup(func() { relay.Close() })

	socket, err := net.DialUDP("udp4", nil, relay.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("client socket: %v", err)
	}

	control, controlProxy := net.Pipe()
	t.Cleanup(func() { controlProxy.Close() })

	association = &proxyAssociation{control: control, socket: socket, ended: make(chan struct{})}
	t.Cleanup(association.close)

	return association, relay
}

// TestProxySendHeader compares the datagram that the client sends to the proxy with the header of RFC 1928 section 7, byte by byte.
func TestProxySendHeader(t *testing.T) {
	association, relay := testProxyAssociationRaw(t)

	tests := []struct {
		name     string
		ip       net.IP
		port     int
		expected []byte // nil if sending must fail
	}{
		{"IPv4 address", net.IP{192, 0, 2, 1}, 0x1234, []byte{0, 0, 0, 1, 192, 0, 2, 1, 0x12, 0x34, 'd', 'a', 't', 'a'}},
		{"IPv4 address in 16 bytes", net.ParseIP("192.0.2.1"), 112, []byte{0, 0, 0, 1, 192, 0, 2, 1, 0, 112, 'd', 'a', 't', 'a'}},
		{"IPv6 address", net.ParseIP("2001:db8::1"), 0xFFFE, []byte{0, 0, 0, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0xFE, 'd', 'a', 't', 'a'}},
		{"no address", nil, 112, nil},
		{"address of 5 bytes", net.IP{1, 2, 3, 4, 5}, 112, nil},
	}

	buffer := make([]byte, maxPacketSize)

	for _, test := range tests {
		err := association.send(test.ip, test.port, []byte("data"))

		if test.expected == nil {
			if err == nil {
				t.Errorf("%s: sending returned no error", test.name)
			}
			continue
		} else if err != nil {
			t.Errorf("%s: sending: %v", test.name, err)
			continue
		}

		relay.SetReadDeadline(time.Now().Add(testProxyWait))
		length, _, err := relay.ReadFromUDP(buffer)
		if err != nil {
			t.Fatalf("%s: the relay socket received nothing: %v", test.name, err)
		} else if !bytes.Equal(buffer[:length], test.expected) {
			t.Errorf("%s: datagram %v, expected %v", test.name, buffer[:length], test.expected)
		}
	}

	// A failed send must not have sent a datagram.
	relay.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if length, _, err := relay.ReadFromUDP(buffer); err == nil {
		t.Errorf("the relay socket received a further datagram: %v", buffer[:length])
	}
}

// TestProxyReceiveHeader sends datagrams from the relay address to the client. The valid ones must be received with data and sender as their headers state, in the order sent.
// The others must be discarded: a datagram shorter than its header, a fragment, one whose sender is a domain name or of an unknown address type, and one that arrives from another address than the relay address.
func TestProxyReceiveHeader(t *testing.T) {
	association, relay := testProxyAssociationRaw(t)
	clientAddress := association.socket.LocalAddr().(*net.UDPAddr)

	other, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("other socket: %v", err)
	}
	defer other.Close()

	headerIPv4 := []byte{0, 0, 0, 1, 192, 0, 2, 1, 0x12, 0x34}
	headerIPv6 := []byte{0, 0, 0, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0xFE}
	senderIPv4 := &net.UDPAddr{IP: net.IP{192, 0, 2, 1}, Port: 0x1234}
	senderIPv6 := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 0xFFFE}

	// with returns the datagram with one byte of it changed.
	with := func(datagram []byte, offset int, value byte) []byte {
		datagram = bytes.Clone(datagram)
		datagram[offset] = value
		return datagram
	}

	datagrams := []struct {
		name     string
		socket   *net.UDPConn
		datagram []byte
		data     string       // Data that must be received.
		sender   *net.UDPAddr // Sender that must be received. nil if the datagram must be discarded.
	}{
		{"IPv4", relay, append(bytes.Clone(headerIPv4), "first"...), "first", senderIPv4},
		{"empty", relay, nil, "", nil},
		{"3 bytes", relay, headerIPv4[:3], "", nil},
		{"IPv4 header without port", relay, headerIPv4[:8], "", nil},
		{"IPv4 header less 1 byte", relay, headerIPv4[:9], "", nil},
		{"IPv6 header less 1 byte", relay, headerIPv6[:21], "", nil},
		{"IPv6 header of the size of an IPv4 header", relay, headerIPv6[:10], "", nil},
		{"first fragment", relay, append(with(headerIPv4, 2, 1), "fragment"...), "", nil},
		{"last fragment", relay, append(with(headerIPv4, 2, 0x81), "fragment"...), "", nil},
		{"domain name", relay, append([]byte{0, 0, 0, 3, 9}, "localhost\x00\x70domain"...), "", nil},
		{"address type 0", relay, append(with(headerIPv4, 3, 0), "type"...), "", nil},
		{"address type 2", relay, append(with(headerIPv4, 3, 2), "type"...), "", nil},
		{"address type 5", relay, append(with(headerIPv6, 3, 5), "type"...), "", nil},
		{"from another address", other, append(bytes.Clone(headerIPv4), "other"...), "", nil},
		{"IPv6", relay, append(bytes.Clone(headerIPv6), "second"...), "second", senderIPv6},
		{"IPv4 without data", relay, headerIPv4, "", senderIPv4},
		{"IPv6 without data", relay, headerIPv6, "", senderIPv6},
		{"reserved bytes set", relay, append(with(with(headerIPv4, 0, 0xFF), 1, 0xFF), "third"...), "third", senderIPv4},
	}

	for _, datagram := range datagrams {
		if _, err := datagram.socket.WriteToUDP(datagram.datagram, clientAddress); err != nil {
			t.Fatalf("%s: sending to the client: %v", datagram.name, err)
		}
	}

	// All datagrams are received into the same buffer before they are compared: a sender must stay as it was returned.
	buffer := make([]byte, maxPacketSize)
	var received []string
	var senders []*net.UDPAddr

	for _, datagram := range datagrams {
		if datagram.sender == nil {
			continue
		}

		association.socket.SetReadDeadline(time.Now().Add(testProxyWait))
		data, sender, err := association.receive(buffer)
		if err != nil {
			t.Fatalf("%s: the client received nothing: %v", datagram.name, err)
		}
		received, senders = append(received, string(data)), append(senders, sender)
	}

	for _, datagram := range datagrams {
		if datagram.sender == nil {
			continue
		}

		if received[0] != datagram.data || !senders[0].IP.Equal(datagram.sender.IP) || senders[0].Port != datagram.sender.Port {
			t.Errorf("%s: received %q from %s, expected %q from %s", datagram.name, received[0], senders[0], datagram.data, datagram.sender)
		}
		received, senders = received[1:], senders[1:]
	}

	association.socket.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if data, sender, err := association.receive(buffer); err == nil {
		t.Errorf("the client received a further datagram: %q from %s", data, sender)
	}
}
