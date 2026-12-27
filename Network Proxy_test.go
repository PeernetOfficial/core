/*
File Name:  Network Proxy_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/dht"
	"github.com/PeernetOfficial/core/protocol"
	"github.com/PeernetOfficial/core/warehouse"
)

// testProxyWait is the time a test waits for a datagram or an event that must arrive.
const testProxyWait = 5 * time.Second

// testProxy is a SOCKS5 proxy for tests. It serves UDP associations on the loopback addresses.
type testProxy struct {
	listen      string // Address to listen on.
	host        string // If set, the proxy URL names the proxy by this host name in place of the IP address that it listens on.
	username    string // If set, the proxy requires this username and password.
	password    string
	version     byte // Protocol version in the reply to the authentication methods.
	versionUDP  byte // Protocol version in the reply to the UDP ASSOCIATE request.
	refuse      byte // Reply code to the UDP ASSOCIATE request. 0 accepts the request. It may be changed while the proxy runs, with the proxy locked.
	unspecified bool // The reply names the relay address as all zeros.
	domain      bool // The reply names the relay address as a domain name.
	silent      bool // The proxy accepts the connection and sends nothing.
	closeAt     byte // The proxy closes the connection in place of a reply: 1 to the authentication methods, 2 to the username and password, 3 to the UDP ASSOCIATE request, 4 after the first 6 bytes of the reply to the request. 0 closes none.

	// delay is the time that the proxy waits before it reads what the client sent.
	delay time.Duration

	listener net.Listener
	wait     sync.WaitGroup
	ended    chan struct{} // Receives a value each time the TCP connection of a client ended.

	sync.Mutex
	controls    []net.Conn        // TCP connections of the clients.
	connected   []time.Time       // Time at which each client connected.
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
			proxy.connected = append(proxy.connected, time.Now())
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
	if proxy.host != "" {
		_, port, _ := net.SplitHostPort(address.Host)
		address.Host = net.JoinHostPort(proxy.host, port)
	}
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

	time.Sleep(proxy.delay)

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
	if proxy.closeAt == 1 {
		control.Close()
		return
	} else if !bytes.Contains(methods, []byte{method}) {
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

		if proxy.closeAt == 2 {
			control.Close()
			return
		} else if string(username) != proxy.username || string(password) != proxy.password {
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
	refuse := proxy.refuse
	proxy.Unlock()

	if proxy.closeAt == 3 {
		control.Close()
		return
	} else if proxy.closeAt == 4 {
		control.Write([]byte{proxy.versionUDP, 0, 0, proxyAddressIPv4, 127, 0})
		control.Close()
		return
	} else if refuse != 0 {
		control.Write([]byte{proxy.versionUDP, refuse, 0, proxyAddressIPv4, 0, 0, 0, 0, 0, 0})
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
		{"proxy by host name", func(proxy *testProxy) { proxy.host = "localhost" }, net.IPv4(127, 0, 0, 1), []byte{proxyMethodNone}, requestIPv4},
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
// does not accept the authentication, refuses the UDP ASSOCIATE request, names a relay address that is not an IP address, or closes the connection in place of a reply.
// The error of a reply that does not arrive names the step of the handshake.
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
		expected  string                 // Error text. If it ends with a colon it is the start of the text. If empty, the error is one of the network.
	}{
		{"unreachable", nil, "", ""},
		{"no answer", func(proxy *testProxy) { proxy.silent = true }, "", "negotiation of the authentication method:"},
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
		{"closes at the authentication methods", func(proxy *testProxy) { proxy.closeAt = 1 }, "", "proxy closed the connection at the negotiation of the authentication method"},
		{"closes at the username and password", func(proxy *testProxy) { proxy.username, proxy.password, proxy.closeAt = "user", "secret", 2 }, "user:secret@", "proxy closed the connection at the authentication by username and password"},
		{"closes at the request", func(proxy *testProxy) { proxy.closeAt = 3 }, "", "proxy closed the connection at the request for a UDP association"},
		{"closes within the reply to the request", func(proxy *testProxy) { proxy.closeAt = 4 }, "", "proxy closed the connection at the request for a UDP association"},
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
			} else if test.expected != "" && err.Error() != test.expected && !(strings.HasSuffix(test.expected, ":") && strings.HasPrefix(err.Error(), test.expected)) {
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

// testBackendInit returns a backend without a network, and the status and the error of the initialization of its network. configure sets the settings before.
// The backend processes packets until the test ends.
func testBackendInit(t *testing.T, configure func(backend *Backend)) (backend *Backend, status int, err error) {
	backend, direct := testBackendLoopback(t)
	direct.socket.Close()
	backend.networks.networks4 = nil
	backend.networks.ipListen = NewIPList()
	backend.UserBlockchain = testBlockchain(t, backend.peerPrivateKey, 0)
	backend.userAgent = "test/1.0"
	configure(backend)

	status, err = backend.initNetwork()

	t.Cleanup(func() {
		for _, network := range slices.Concat(backend.GetNetworks(4), backend.GetNetworks(6)) {
			network.Terminate()
		}
	})

	return backend, status, err
}

// testBackendProxy returns a backend whose network is initialized with the proxy URL as the Proxy setting and with the setting IPVersion, and the status and the error of the initialization.
// The settings Listen, EnableUPnP and PortForward are set as well.
func testBackendProxy(t *testing.T, proxyURL string, ipVersion int) (backend *Backend, status int, err error) {
	return testBackendInit(t, func(backend *Backend) {
		backend.Config.Proxy, backend.Config.Listen, backend.Config.EnableUPnP, backend.Config.PortForward, backend.Config.IPVersion = proxyURL, []string{"127.0.0.1:0"}, true, 4000, ipVersion
	})
}

// testProxyRead waits for a datagram on the socket. It returns nil if none arrives within the time.
func testProxyRead(socket *net.UDPConn, wait time.Duration) (raw []byte, sender *net.UDPAddr) {
	buffer := make([]byte, maxPacketSize)
	socket.SetReadDeadline(time.Now().Add(wait))
	length, sender, err := socket.ReadFromUDP(buffer)
	if err != nil {
		return nil, nil
	}

	return buffer[:length], sender
}

// testProxyExpectPacket expects a packet of the backend with the command to arrive on the socket of a peer, sent from the port of the proxy.
func testProxyExpectPacket(t *testing.T, name string, backend *Backend, socket *net.UDPConn, privateKey ed25519.PrivateKey, command uint8, relay *testProxyRelay) (message *protocol.MessageRaw, sender *net.UDPAddr) {
	t.Helper()

	raw, sender := testProxyRead(socket, testProxyWait)
	if raw == nil {
		t.Fatalf("%s: no packet arrived", name)
	}
	relayRemote := relay.remote4
	if !IsIPv4(sender.IP) {
		relayRemote = relay.remote6
	}
	if proxyPort := relayRemote.LocalAddr().(*net.UDPAddr).Port; sender.Port != proxyPort {
		t.Errorf("%s: the packet arrived from port %d, expected port %d of the proxy", name, sender.Port, proxyPort)
	}

	packet, senderPublicKey, err := protocol.PacketDecrypt(raw, testKeyPair(t, privateKey), nil)
	if err != nil || !senderPublicKey.Equal(backend.peerPublicKey) {
		t.Fatalf("%s: the packet is not one of the backend: %v", name, err)
	} else if packet.Command != command {
		t.Fatalf("%s: packet with the command %d, expected %d", name, packet.Command, command)
	}

	return &protocol.MessageRaw{SenderPublicKey: senderPublicKey, PacketRaw: *packet}, sender
}

// testProxyRetry sets the time between two attempts to connect to the proxy for the duration of the test.
func testProxyRetry(t *testing.T, retry time.Duration) {
	previous := proxyRetry
	proxyRetry = retry
	t.Cleanup(func() { proxyRetry = previous })
}

// TestProxyNetwork starts a backend with a proxy. Its only network is the one over the proxy: no socket on a network adapter, the features IPv4_LISTEN and IPv6_LISTEN.
// An Announcement to a peer arrives from the address of the proxy and reports the local port of the socket to the proxy as internal port and no external port.
// An Announcement of the peer, sent to the address of the proxy, registers the peer with its own address, and the Response arrives from the address of the proxy.
func TestProxyNetwork(t *testing.T) {
	testRootPeers(t)
	proxy := newTestProxy(t, func(proxy *testProxy) { proxy.username, proxy.password = "user", "secret" })

	backend, status, err := testBackendProxy(t, proxy.url(), 0)
	if status != ExitSuccess || err != nil {
		t.Fatalf("status %d and error %v, expected the status %d", status, err, ExitSuccess)
	}
	relay := proxy.relay(t, 0)

	networks4, networks6 := backend.GetNetworks(4), backend.GetNetworks(6)
	if len(networks4) != 1 || len(networks6) != 1 || networks4[0] != networks6[0] {
		t.Fatalf("%d networks for IPv4 and %d for IPv6, expected the same one network for both", len(networks4), len(networks6))
	}
	network := networks4[0]
	association := network.proxy.association.Load()

	if network.socket != nil || network.broadcastSocket != nil || network.multicastSocket != nil || len(backend.networks.ipListen.ipListen) != 0 {
		t.Errorf("the network over the proxy has a socket on a network adapter")
	}

	features := byte(1<<protocol.FeatureIPv4Listen | 1<<protocol.FeatureIPv6Listen)
	if backend.FeatureSupport() != features {
		t.Errorf("features %08b, expected %08b", backend.FeatureSupport(), features)
	}

	// 1. The backend contacts a peer.
	peerPublicKey, peerPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	socket, address := testSocket(t)

	backend.contactArbitraryPeer(peerPublicKey, &peerAddress{IP: address.IP, Port: uint16(address.Port)}, nil, true)

	message, proxyAddress := testProxyExpectPacket(t, "Announcement", backend, socket, peerPrivateKey, protocol.CommandAnnouncement, relay)
	if announce, err := protocol.DecodeAnnouncement(message); err != nil {
		t.Fatalf("Announcement: %v", err)
	} else if association.port == 0 || announce.PortInternal != association.port || announce.PortExternal != 0 || announce.Features != features {
		t.Errorf("Announcement: internal port %d, external port %d, features %08b. Expected the port %d of the socket to the proxy, no external port and the features %08b.", announce.PortInternal, announce.PortExternal, announce.Features, association.port, features)
	}

	// 2. The peer sends an Announcement to the address of the proxy.
	announcement := protocol.EncodeAnnouncement(true, &protocol.Requests{FindSelf: 5}, 1<<protocol.FeatureIPv4Listen, 0, 0, "test/1.0")[0]
	if _, err = socket.WriteToUDP(testPacket(t, peerPrivateKey, backend.peerPublicKey, protocol.CommandAnnouncement, announcement), proxyAddress); err != nil {
		t.Fatal(err)
	}

	testProxyExpectPacket(t, "Response", backend, socket, peerPrivateKey, protocol.CommandResponse, relay)

	peer := backend.PeerlistLookup(peerPublicKey)
	if peer == nil {
		t.Fatalf("the peer is not in the peer list")
	}
	if connections := peer.GetConnections(true); len(connections) != 1 || !connections[0].Address.IP.Equal(address.IP) || connections[0].Address.Port != address.Port || connections[0].Network != network {
		t.Errorf("%d connections to the peer, expected one to its address %s via the network over the proxy", len(connections), address)
	}

	if raw, sender := testProxyRead(socket, 100*time.Millisecond); raw != nil {
		t.Errorf("a further packet arrived, from %s", sender)
	}
}

// TestProxyStartErrors starts a backend with a Proxy setting that is not the URL of a SOCKS5 proxy, and with a proxy that is unreachable, refuses the UDP ASSOCIATE request, closes the connection at it or rejects the password.
// The initialization returns the status for it and an error that names the proxy by host and port. The backend has no network, and an Announcement to a peer does not arrive.
func TestProxyStartErrors(t *testing.T) {
	testRootPeers(t)

	// A port that was just closed stands in for a proxy that is unreachable.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	unreachable := listener.Addr().String()
	listener.Close()

	tests := []struct {
		name      string
		configure func(proxy *testProxy) // nil for no proxy
		url       string                 // The text ADDRESS stands for host and port of the proxy.
		status    int
		expected  string // Error text. If it ends with a colon it is the start of the text.
	}{
		{"scheme http", nil, "http://user:secret@" + unreachable, ExitErrorConfigParse, "proxy URL must start with socks5://"},
		{"no port", nil, "socks5://user:secret@127.0.0.1", ExitErrorConfigParse, "proxy URL without valid port"},
		{"unreachable", nil, "socks5://user:secret@" + unreachable, ExitErrorProxy, "proxy " + unreachable + ":"},
		{"command not supported", func(proxy *testProxy) { proxy.refuse = 7 }, "socks5://ADDRESS", ExitErrorProxy, "proxy ADDRESS: proxy refused the UDP association: command not supported"},
		{"closes at the request", func(proxy *testProxy) { proxy.closeAt = 3 }, "socks5://ADDRESS", ExitErrorProxy, "proxy ADDRESS: proxy closed the connection at the request for a UDP association"},
		{"wrong password", func(proxy *testProxy) { proxy.username, proxy.password = "user", "other" }, "socks5://user:secret@ADDRESS", ExitErrorProxy, "proxy ADDRESS: proxy rejected username and password"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.configure != nil {
				proxy := newTestProxy(t, test.configure)
				test.url = strings.ReplaceAll(test.url, "ADDRESS", proxy.listener.Addr().String())
				test.expected = strings.ReplaceAll(test.expected, "ADDRESS", proxy.listener.Addr().String())
			}

			backend, status, err := testBackendProxy(t, test.url, 0)

			if status != test.status || err == nil {
				t.Fatalf("status %d and error %v, expected the status %d and an error", status, err, test.status)
			} else if err.Error() != test.expected && !(strings.HasSuffix(test.expected, ":") && strings.HasPrefix(err.Error(), test.expected)) {
				t.Errorf("error %q, expected %q", err, test.expected)
			} else if strings.Contains(err.Error(), "secret") {
				t.Errorf("the error contains the password: %v", err)
			}

			if len(backend.GetNetworks(4)) != 0 || len(backend.GetNetworks(6)) != 0 || backend.FeatureSupport() != 0 {
				t.Errorf("the backend has a network: %d for IPv4, %d for IPv6, features %08b", len(backend.GetNetworks(4)), len(backend.GetNetworks(6)), backend.FeatureSupport())
			}

			peerPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)
			socket, address := testSocket(t)
			backend.contactArbitraryPeer(peerPublicKey, &peerAddress{IP: address.IP, Port: uint16(address.Port)}, nil, true)

			if raw, sender := testProxyRead(socket, 100*time.Millisecond); raw != nil {
				t.Errorf("a packet arrived at the peer, from %s", sender)
			}
		})
	}
}

// TestProxyFileTransfer lets a backend with a proxy read a file from a peer. All packets of the backend arrive at the peer from the address of the proxy.
func TestProxyFileTransfer(t *testing.T) {
	testRootPeers(t)
	proxy := newTestProxy(t, nil)

	backendA, status, err := testBackendProxy(t, proxy.url(), 0)
	if status != ExitSuccess || err != nil {
		t.Fatalf("status %d and error %v, expected the status %d", status, err, ExitSuccess)
	}
	relay := proxy.relay(t, 0)

	backendB, networkB := testBackendLive(t, 0)
	if backendB.UserWarehouse, err = warehouse.Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}

	file := make([]byte, 300000)
	rand.Read(file)
	hash, _, err := backendB.UserWarehouse.CreateFile(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}

	peerB, _ := backendA.PeerlistAdd(backendB.peerPublicKey, &Connection{backend: backendA, Network: backendA.GetNetworks(4)[0], Address: networkB.address, PortInternal: uint16(networkB.address.Port)})

	testWait(t, "file transfer", 10*time.Second, func() {
		reader, fileSize, transferSize, _, err := peerB.FileTransferRequest(hash, 0, uint64(len(file)))
		if err != nil {
			t.Errorf("request: %v", err)
			return
		}
		defer reader.Close()

		if data, err := io.ReadAll(reader); err != nil || !bytes.Equal(data, file) || fileSize != uint64(len(file)) || transferSize != uint64(len(file)) {
			t.Errorf("%d bytes read with the error %v, file size %d, transfer size %d. Expected the %d bytes of the file.", len(data), err, fileSize, transferSize, len(file))
		}
	})

	peerA := backendB.PeerlistLookup(backendA.peerPublicKey)
	if peerA == nil {
		t.Fatalf("the backend is not in the peer list of the peer")
	}

	connections := append(peerA.GetConnections(true), peerA.GetConnections(false)...)
	if proxyPort := relay.remote4.LocalAddr().(*net.UDPAddr).Port; len(connections) != 1 || connections[0].Address.Port != proxyPort {
		t.Errorf("the peer has %d connections to the backend, expected one to port %d of the proxy", len(connections), proxyPort)
	}
}

// TestProxyReconnect stops the proxy of a backend. From then on sending fails and no packet arrives at a peer. The backend connects to the proxy every proxyRetry:
// a proxy at the same address first refuses the association, then accepts it. With the new association the backend contacts the root peer and starts a routing table refresh.
func TestProxyReconnect(t *testing.T) {
	testRootPeers(t)
	testProxyRetry(t, 200*time.Millisecond)

	proxy := newTestProxy(t, nil)
	proxyAddress := proxy.listener.Addr().String()

	backend, status, err := testBackendProxy(t, proxy.url(), 0)
	if status != ExitSuccess || err != nil {
		t.Fatalf("status %d and error %v, expected the status %d", status, err, ExitSuccess)
	}
	network := backend.GetNetworks(4)[0]
	first := network.proxy.association.Load()

	// A peer in the routing table: a routing table refresh sends a request to it.
	testPeerSocket(t, backend, network)
	lookups := make(chan []byte, 100)
	backend.nodesDHT.SendRequest = func(request *dht.InformationRequest) {
		lookups <- request.Key
		for range request.Nodes {
			request.Done()
		}
	}

	// A socket stands in for a root peer.
	rootPublicKey, rootPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
	socket, rootAddress := testSocket(t)
	rootPeers[publicKey2Array(rootPublicKey)] = &rootPeer{publicKey: rootPublicKey, addresses: []*net.UDPAddr{rootAddress}, backend: backend}

	// expectOffline checks that sending fails, that a contact to the root peer does not arrive and that the association is the first one.
	expectOffline := func(name string) {
		t.Helper()

		if err := network.send(rootAddress.IP, rootAddress.Port, []byte("data")); err == nil {
			t.Errorf("%s: sending returned no error", name)
		}

		backend.contactRootPeers()

		if raw, sender := testProxyRead(socket, 300*time.Millisecond); raw != nil {
			t.Errorf("%s: a packet arrived at the root peer, from %s", name, sender)
		}
		if network.proxy.association.Load() != first {
			t.Errorf("%s: the backend has a new association", name)
		}
		if len(lookups) != 0 {
			t.Errorf("%s: a routing table refresh was started", name)
		}
	}

	// 1. The first association.
	backend.contactRootPeers()
	testProxyExpectPacket(t, "first association", backend, socket, rootPrivateKey, protocol.CommandAnnouncement, proxy.relay(t, 0))

	// 2. The proxy stops.
	proxy.close()

	select {
	case <-first.ended:
	case <-time.After(testProxyWait):
		t.Fatalf("the association did not end")
	}

	expectOffline("proxy stopped")

	// 3. A proxy at the same address refuses the association.
	second := newTestProxy(t, func(proxy *testProxy) { proxy.listen, proxy.refuse = proxyAddress, 1 })

	var connected []time.Time
	for deadline := time.Now().Add(testProxyWait); len(connected) < 4; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the backend connected to the proxy %d times, expected 4 times", len(connected))
		}

		second.Lock()
		connected = slices.Clone(second.connected)
		second.Unlock()
	}

	if elapsed := connected[3].Sub(connected[0]); elapsed < 2*proxyRetry {
		t.Errorf("the backend connected to the proxy 4 times in %s, expected one attempt every %s", elapsed, proxyRetry)
	}

	expectOffline("proxy refuses")

	// 4. The proxy accepts the association.
	second.Lock()
	second.refuse = 0
	second.Unlock()

	testProxyExpectPacket(t, "second association", backend, socket, rootPrivateKey, protocol.CommandAnnouncement, second.relay(t, 0))

	if association := network.proxy.association.Load(); association == first {
		t.Errorf("the backend has no new association")
	} else if port, _ := network.SelfReportedPorts(); port != association.port || port == 0 {
		t.Errorf("the backend reports the internal port %d, expected the port %d of the socket of the new association", port, association.port)
	}

	select {
	case key := <-lookups:
		if !bytes.Equal(key, backend.peerPublicKey) {
			t.Errorf("the routing table refresh started with a lookup for another key than the own Peer ID")
		}
	case <-time.After(testProxyWait):
		t.Errorf("no routing table refresh was started")
	}
}

// TestProxyTerminate terminates the network over the proxy: while the association lasts, while the backend waits for the next attempt to connect to a proxy that stopped,
// and while such an attempt is in progress. The association ends, the features IPv4_LISTEN and IPv6_LISTEN are not set any more, and the backend does not connect to the proxy again.
// An association that the attempt in progress establishes is ended.
func TestProxyTerminate(t *testing.T) {
	testRootPeers(t)
	testProxyRetry(t, 100*time.Millisecond)

	for _, name := range []string{"association lasts", "proxy stopped", "attempt in progress"} {
		t.Run(name, func(t *testing.T) {
			proxy := newTestProxy(t, nil)
			proxyAddress := proxy.listener.Addr().String()

			backend, status, err := testBackendProxy(t, proxy.url(), 0)
			if status != ExitSuccess || err != nil {
				t.Fatalf("status %d and error %v, expected the status %d", status, err, ExitSuccess)
			}
			network := backend.GetNetworks(4)[0]
			association := network.proxy.association.Load()
			relay := proxy.relay(t, 0)

			if name != "association lasts" {
				proxy.close()

				select {
				case <-association.ended:
				case <-time.After(testProxyWait):
					t.Fatalf("the association did not end")
				}

				// The backend has started to connect again. The network is terminated between two attempts.
				time.Sleep(proxyRetry * 3 / 2)
			}

			// A proxy at the address answers after a time: the network is terminated while the backend waits for the answer.
			if name == "attempt in progress" {
				proxy = newTestProxy(t, func(proxy *testProxy) { proxy.listen, proxy.delay = proxyAddress, 5*proxyRetry })

				for deadline := time.Now().Add(testProxyWait); ; time.Sleep(time.Millisecond) {
					proxy.Lock()
					connected := len(proxy.connected)
					proxy.Unlock()

					if connected > 0 {
						break
					} else if time.Now().After(deadline) {
						t.Fatalf("the backend did not connect to the proxy")
					}
				}
			}

			network.Terminate()
			network.Terminate()

			select {
			case <-association.ended:
			default:
				t.Errorf("the association did not end")
			}
			select {
			case <-relay.ended:
			case <-time.After(testProxyWait):
				t.Errorf("the proxy did not see the TCP connection end")
			}

			if backend.FeatureSupport() != 0 {
				t.Errorf("features %08b, expected none", backend.FeatureSupport())
			}
			if err := network.send(net.IPv4(127, 0, 0, 1), 1, []byte("data")); err == nil {
				t.Errorf("sending returned no error")
			}

			// The association of the attempt in progress is ended.
			if name == "attempt in progress" {
				select {
				case <-proxy.relay(t, 0).ended:
				case <-time.After(testProxyWait):
					t.Errorf("the association that was established after the network was terminated did not end")
				}

				association = network.proxy.association.Load()
			}

			// A proxy at the address is not connected to.
			if name == "proxy stopped" {
				proxy = newTestProxy(t, func(proxy *testProxy) { proxy.listen = proxyAddress })
			}
			proxy.Lock()
			connections := len(proxy.connected)
			proxy.Unlock()

			time.Sleep(4 * proxyRetry)

			proxy.Lock()
			defer proxy.Unlock()

			if len(proxy.connected) != connections || network.proxy.association.Load() != association {
				t.Errorf("the backend connected to the proxy after the network was terminated")
			}
		})
	}
}

// testSocketIP opens a UDP socket on a free port of the IP address. It is closed when the test ends.
func testSocketIP(t *testing.T, ip net.IP) (socket *net.UDPConn, address *net.UDPAddr) {
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })

	return socket, socket.LocalAddr().(*net.UDPAddr)
}

// TestProxyIPVersion starts a backend with a proxy and the setting IPVersion. With 4 and with 6, the network over the proxy is used for the addresses of that IP version only, and the backend reports the listen feature of that version only.
// An Announcement to a peer at an address of that version arrives. One to a peer at an address of the other version is not sent to the proxy, and an Announcement of that peer, which the proxy forwards, is discarded.
// When the network is terminated, the backend listens on no network and reports no listen feature.
func TestProxyIPVersion(t *testing.T) {
	testRootPeers(t)

	ip4, ip6 := net.IPv4(127, 0, 0, 1), net.IPv6loopback
	feature4, feature6 := byte(1<<protocol.FeatureIPv4Listen), byte(1<<protocol.FeatureIPv6Listen)

	tests := []struct {
		name      string
		version   int
		networks4 int    // Count of networks for IPv4.
		networks6 int    // Count of networks for IPv6.
		features  byte   // Features that the backend reports.
		used      net.IP // Address of a peer of an IP version that the backend uses.
		other     net.IP // Address of a peer of the IP version that the backend leaves out, nil if it uses both.
	}{
		{"IPVersion 0", 0, 1, 1, feature4 | feature6, ip6, nil},
		{"IPVersion 4", 4, 1, 0, feature4, ip4, ip6},
		{"IPVersion 6", 6, 0, 1, feature6, ip6, ip4},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			proxy := newTestProxy(t, nil)

			backend, status, err := testBackendProxy(t, proxy.url(), test.version)
			if status != ExitSuccess || err != nil {
				t.Fatalf("status %d and error %v, expected the status %d", status, err, ExitSuccess)
			}
			relay := proxy.relay(t, 0)
			if relay.remote6 == nil {
				t.Skip("the host has no IPv6 loopback address")
			}

			if len(backend.GetNetworks(4)) != test.networks4 || len(backend.GetNetworks(6)) != test.networks6 {
				t.Fatalf("%d networks for IPv4 and %d for IPv6, expected %d and %d", len(backend.GetNetworks(4)), len(backend.GetNetworks(6)), test.networks4, test.networks6)
			} else if backend.FeatureSupport() != test.features {
				t.Errorf("features %08b, expected %08b", backend.FeatureSupport(), test.features)
			}
			network := slices.Concat(backend.GetNetworks(4), backend.GetNetworks(6))[0]

			// 1. The backend contacts a peer at an address of an IP version that it uses.
			usedPublicKey, usedPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
			usedSocket, usedAddress := testSocketIP(t, test.used)

			backend.contactArbitraryPeer(usedPublicKey, &peerAddress{IP: usedAddress.IP, Port: uint16(usedAddress.Port)}, nil, true)

			message, proxyAddress := testProxyExpectPacket(t, "Announcement", backend, usedSocket, usedPrivateKey, protocol.CommandAnnouncement, relay)
			if announce, err := protocol.DecodeAnnouncement(message); err != nil {
				t.Fatalf("Announcement: %v", err)
			} else if announce.Features != test.features {
				t.Errorf("Announcement: features %08b, expected %08b", announce.Features, test.features)
			}

			announcement := protocol.EncodeAnnouncement(true, &protocol.Requests{FindSelf: 5}, feature4|feature6, 0, 0, "test/1.0")[0]

			otherPublicKey, otherPrivateKey, _ := ed25519.GenerateKey(rand.Reader)
			var otherSocket *net.UDPConn

			if test.other != nil {
				// 2. The backend contacts a peer at an address of the other IP version.
				var otherAddress *net.UDPAddr
				otherSocket, otherAddress = testSocketIP(t, test.other)

				backend.contactArbitraryPeer(otherPublicKey, &peerAddress{IP: otherAddress.IP, Port: uint16(otherAddress.Port)}, nil, true)

				if raw, sender := testProxyRead(otherSocket, 100*time.Millisecond); raw != nil {
					t.Errorf("a packet arrived at the peer at the address of the other IP version, from %s", sender)
				}

				// 3. That peer sends an Announcement to the address of the proxy. The proxy forwards it to the backend.
				relayOther := relay.remote4
				if !IsIPv4(test.other) {
					relayOther = relay.remote6
				}
				if _, err = otherSocket.WriteToUDP(testPacket(t, otherPrivateKey, backend.peerPublicKey, protocol.CommandAnnouncement, announcement), relayOther.LocalAddr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
			}

			// 4. The peer at the address of the IP version that the backend uses sends an Announcement to the address of the proxy.
			if _, err = usedSocket.WriteToUDP(testPacket(t, usedPrivateKey, backend.peerPublicKey, protocol.CommandAnnouncement, announcement), proxyAddress); err != nil {
				t.Fatal(err)
			}

			testProxyExpectPacket(t, "Response", backend, usedSocket, usedPrivateKey, protocol.CommandResponse, relay)

			if peer := backend.PeerlistLookup(usedPublicKey); peer == nil {
				t.Errorf("the peer is not in the peer list")
			} else if connections := peer.GetConnections(true); len(connections) != 1 || !connections[0].Address.IP.Equal(usedAddress.IP) || connections[0].Address.Port != usedAddress.Port || connections[0].Network != network {
				t.Errorf("%d connections to the peer, expected one to its address %s via the network over the proxy", len(connections), usedAddress)
			}

			// The Announcement of the peer at the address of the other IP version was sent before the one that the backend answered.
			if test.other != nil {
				if raw, sender := testProxyRead(otherSocket, 100*time.Millisecond); raw != nil {
					t.Errorf("a packet arrived at the peer at the address of the other IP version, from %s", sender)
				}
				if backend.PeerlistLookup(otherPublicKey) != nil {
					t.Errorf("the peer at the address of the other IP version is in the peer list")
				}
			}

			// 5. The network is terminated.
			network.Terminate()

			if backend.networks.countListen4 != 0 || backend.networks.countListen6 != 0 || backend.FeatureSupport() != 0 {
				t.Errorf("after the network was terminated the backend listens on %d networks for IPv4 and %d for IPv6 and reports the features %08b, expected none", backend.networks.countListen4, backend.networks.countListen6, backend.FeatureSupport())
			}
		})
	}
}
