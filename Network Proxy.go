/*
File Name:  Network Proxy.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner

SOCKS5 client for UDP (RFC 1928). A UDP association with the proxy carries the packets: each datagram between the client and the proxy
starts with a header that names the address of the remote peer. The association lasts as long as the TCP connection of the handshake is open.
*/

package core

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// Values of the SOCKS5 protocol (RFC 1928, RFC 1929).
const (
	proxyVersion         = 5 // Protocol version of SOCKS5.
	proxyVersionPassword = 1 // Version of the username/password authentication.
	proxyMethodNone      = 0 // No authentication.
	proxyMethodPassword  = 2 // Authentication by username and password.
	proxyCommandUDP      = 3 // UDP ASSOCIATE.
	proxyAddressIPv4     = 1 // The address is an IPv4 address of 4 bytes.
	proxyAddressDomain   = 3 // The address is a domain name: 1 byte length followed by the name.
	proxyAddressIPv6     = 4 // The address is an IPv6 address of 16 bytes.
)

// Size of the header of a datagram between the client and the proxy: 2 bytes reserved, 1 byte fragment number, 1 byte address type, the address and 2 bytes port.
const (
	proxyHeaderSizeIPv4 = 4 + net.IPv4len + 2
	proxyHeaderSizeIPv6 = 4 + net.IPv6len + 2
)

// proxyReplies are the texts of the reply codes of the proxy (RFC 1928 section 6). Code 0 is success.
var proxyReplies = [...]string{"succeeded", "general SOCKS server failure", "connection not allowed by ruleset", "network unreachable", "host unreachable", "connection refused", "TTL expired", "command not supported", "address type not supported"}

// proxySettings are the settings of a SOCKS5 proxy.
type proxySettings struct {
	address      string // Host and port of the proxy.
	authenticate bool   // Whether the client authenticates by username and password.
	username     string // Username, 1 to 255 bytes.
	password     string // Password, 1 to 255 bytes.
}

// parseProxyURL parses the URL of a SOCKS5 proxy in the form "socks5://[user:password@]host:port".
func parseProxyURL(text string) (settings *proxySettings, err error) {
	parsed, err := url.Parse(text)
	if err != nil {
		// The error of the parser quotes the URL, which may contain the password.
		return nil, errors.New("invalid proxy URL")
	} else if parsed.Scheme != "socks5" {
		return nil, errors.New("proxy URL must start with socks5://")
	} else if parsed.Hostname() == "" {
		return nil, errors.New("proxy URL without host")
	} else if port, err := strconv.ParseUint(parsed.Port(), 10, 16); err != nil || port == 0 {
		return nil, errors.New("proxy URL without valid port")
	}

	settings = &proxySettings{address: parsed.Host}

	if parsed.User != nil {
		settings.authenticate = true
		settings.username = parsed.User.Username()
		settings.password, _ = parsed.User.Password()

		if len(settings.username) < 1 || len(settings.username) > 255 || len(settings.password) < 1 || len(settings.password) > 255 {
			return nil, errors.New("proxy URL must have a username and a password of 1 to 255 bytes each")
		}
	}

	return settings, nil
}

// proxyAssociation is a UDP association with a SOCKS5 proxy. The remote peers see the address of the proxy.
type proxyAssociation struct {
	control   net.Conn      // TCP connection of the handshake. The association ends when it is closed by either side.
	socket    *net.UDPConn  // UDP socket connected to the relay address of the proxy. Datagrams from any other address are discarded by the operating system.
	ended     chan struct{} // Closed when the association ended. Sending and receiving fail from then on.
	closeOnce sync.Once
}

// proxyAssociate connects to the proxy, authenticates and requests a UDP association. timeout is the time for the connect and the handshake.
func proxyAssociate(settings *proxySettings, timeout time.Duration) (association *proxyAssociation, err error) {
	control, err := (&net.Dialer{Timeout: timeout}).Dial("tcp", settings.address)
	if err != nil {
		return nil, err
	}

	// The TCP connection is closed if the association is not established.
	defer func() {
		if err != nil {
			control.Close()
		}
	}()

	relay, err := proxyHandshake(control, settings, timeout)
	if err != nil {
		return nil, err
	}

	socket, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		return nil, err
	}

	association = &proxyAssociation{control: control, socket: socket, ended: make(chan struct{})}

	// The proxy sends no data on the TCP connection after the handshake. The read returns when the connection is closed or broken, which ends the association.
	go func() {
		io.Copy(io.Discard, control)
		association.close()
	}()

	return association, nil
}

// proxyHandshake negotiates the authentication method, authenticates and sends the UDP ASSOCIATE request. It returns the relay address: where the proxy accepts the datagrams of the client.
func proxyHandshake(control net.Conn, settings *proxySettings, timeout time.Duration) (relay *net.UDPAddr, err error) {
	if err = control.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}

	// The client offers one method: username and password if the settings carry them, otherwise no authentication.
	method := byte(proxyMethodNone)
	if settings.authenticate {
		method = proxyMethodPassword
	}

	var reply [4]byte
	if _, err = control.Write([]byte{proxyVersion, 1, method}); err != nil {
		return nil, err
	} else if _, err = io.ReadFull(control, reply[:2]); err != nil {
		return nil, err
	} else if reply[0] != proxyVersion {
		return nil, errors.New("proxy is not a SOCKS5 proxy")
	} else if reply[1] != method {
		return nil, errors.New("proxy does not accept the authentication method")
	}

	if settings.authenticate {
		request := []byte{proxyVersionPassword, byte(len(settings.username))}
		request = append(request, settings.username...)
		request = append(request, byte(len(settings.password)))
		request = append(request, settings.password...)

		if _, err = control.Write(request); err != nil {
			return nil, err
		} else if _, err = io.ReadFull(control, reply[:2]); err != nil {
			return nil, err
		} else if reply[1] != 0 {
			return nil, errors.New("proxy rejected username and password")
		}
	}

	// The request carries the address that the client sends its datagrams from. It is not known behind a NAT and is sent as all zeros, in the IP version of the connection to the proxy.
	proxyIP := control.RemoteAddr().(*net.TCPAddr).IP
	request := []byte{proxyVersion, proxyCommandUDP, 0, proxyAddressIPv4, 0, 0, 0, 0, 0, 0}
	if !IsIPv4(proxyIP) {
		request = append([]byte{proxyVersion, proxyCommandUDP, 0, proxyAddressIPv6}, make([]byte, net.IPv6len+2)...)
	}

	if _, err = control.Write(request); err != nil {
		return nil, err
	} else if _, err = io.ReadFull(control, reply[:4]); err != nil {
		return nil, err
	} else if reply[0] != proxyVersion {
		return nil, errors.New("proxy is not a SOCKS5 proxy")
	} else if reply[1] != 0 {
		if int(reply[1]) < len(proxyReplies) {
			return nil, fmt.Errorf("proxy refused the UDP association: %s", proxyReplies[reply[1]])
		}
		return nil, fmt.Errorf("proxy refused the UDP association: reply code %d", reply[1])
	}

	var address []byte
	switch reply[3] {
	case proxyAddressIPv4:
		address = make([]byte, net.IPv4len+2)
	case proxyAddressIPv6:
		address = make([]byte, net.IPv6len+2)
	default:
		return nil, errors.New("proxy returned a relay address that is not an IP address")
	}

	if _, err = io.ReadFull(control, address); err != nil {
		return nil, err
	}

	relay = &net.UDPAddr{IP: address[:len(address)-2], Port: int(address[len(address)-2])<<8 | int(address[len(address)-1])}

	// A proxy that does not name its IP address is reached at the address of the TCP connection.
	if relay.IP.IsUnspecified() {
		relay.IP = proxyIP
	}

	// The connection stays open without a deadline for as long as the association is used.
	if err = control.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}

	return relay, nil
}

// send sends the data to the remote address through the proxy.
func (association *proxyAssociation) send(IP net.IP, port int, data []byte) (err error) {
	var datagram []byte

	if ip4 := IP.To4(); ip4 != nil {
		datagram = make([]byte, proxyHeaderSizeIPv4, proxyHeaderSizeIPv4+len(data))
		datagram[3] = proxyAddressIPv4
		copy(datagram[4:], ip4)
	} else if len(IP) == net.IPv6len {
		datagram = make([]byte, proxyHeaderSizeIPv6, proxyHeaderSizeIPv6+len(data))
		datagram[3] = proxyAddressIPv6
		copy(datagram[4:], IP)
	} else {
		return errors.New("invalid IP address")
	}

	datagram[len(datagram)-2], datagram[len(datagram)-1] = byte(port>>8), byte(port)

	_, err = association.socket.Write(append(datagram, data...))
	return err
}

// receive waits for the next datagram of a remote peer. It returns the data, which is a part of the buffer, and the address of the remote peer.
// A datagram that is a fragment, or whose sender is not an IP address, is discarded. An error of the socket is returned; once the association ended, every call returns an error.
func (association *proxyAssociation) receive(buffer []byte) (data []byte, sender *net.UDPAddr, err error) {
	for {
		var length int
		if length, err = association.socket.Read(buffer); err != nil {
			return nil, nil, err
		}

		var headerSize int
		if length >= proxyHeaderSizeIPv4 && buffer[3] == proxyAddressIPv4 {
			headerSize = proxyHeaderSizeIPv4
		} else if length >= proxyHeaderSizeIPv6 && buffer[3] == proxyAddressIPv6 {
			headerSize = proxyHeaderSizeIPv6
		} else {
			continue
		}

		// A fragment is discarded.
		if buffer[2] != 0 {
			continue
		}

		// The address is copied, as the caller may use the buffer again.
		sender = &net.UDPAddr{IP: append(net.IP(nil), buffer[4:headerSize-2]...), Port: int(buffer[headerSize-2])<<8 | int(buffer[headerSize-1])}

		return buffer[headerSize:length], sender, nil
	}
}

// close ends the association. It is safe to call close multiple times.
func (association *proxyAssociation) close() {
	association.closeOnce.Do(func() {
		association.control.Close()
		association.socket.Close()
		close(association.ended)
	})
}
