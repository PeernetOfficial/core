/*
File Name:  Networks_test.go
Copyright:  2026 Kleissner Ventures Ltd
Author:     Peter Kleissner
*/

package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"hash/maphash"
	mathrand "math/rand"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/PeernetOfficial/core/pdt"
	"github.com/PeernetOfficial/core/protocol"
)

// TestWorkerQueue checks which worker processes the packets of a sender. All packets from one address go to the same worker: the address is the IP address and the port, and an IPv4 address
// counts the same in its 4 byte and in its 16 byte form. The addresses spread over the workers, also the ports of one IP address and the IP addresses with one port.
// Addresses that differ in one byte only are 256 addresses, each used several times.
// The bounds are far from what chance gives: an even share of 4000 addresses varies by about 21 addresses with 8 workers, and a worker has none of 256 addresses in about 1 of 10^15 cases.
func TestWorkerQueue(t *testing.T) {
	const addresses = 4000

	for _, count := range []int{1, 2, 3, 8} {
		nets := &Networks{workerSeed: maphash.MakeSeed()}
		for n := 0; n < count; n++ {
			nets.rawPacketsIncoming = append(nets.rawPacketsIncoming, make(chan networkWire))
		}

		for _, test := range []struct {
			name    string
			few     bool // Whether the addresses are 256 only.
			address func(n int) *net.UDPAddr
		}{
			{"random IPv4 addresses", false, func(n int) *net.UDPAddr {
				return &net.UDPAddr{IP: testRandomIP(net.IPv4len), Port: 1 + mathrand.Intn(65535)}
			}},
			{"random IPv6 addresses", false, func(n int) *net.UDPAddr {
				return &net.UDPAddr{IP: testRandomIP(net.IPv6len), Port: 1 + mathrand.Intn(65535)}
			}},
			{"ports of one IPv4 address", false, func(n int) *net.UDPAddr {
				return &net.UDPAddr{IP: net.IP{203, 0, 113, 5}, Port: 1 + n}
			}},
			{"ports of one IPv4 address that differ in the low byte", true, func(n int) *net.UDPAddr {
				return &net.UDPAddr{IP: net.IP{203, 0, 113, 5}, Port: 0x1300 | n%256}
			}},
			{"ports of one IPv4 address that differ in the high byte", true, func(n int) *net.UDPAddr {
				return &net.UDPAddr{IP: net.IP{203, 0, 113, 5}, Port: n%256<<8 | 0x13}
			}},
			{"IPv4 addresses with one port that differ in the last byte", true, func(n int) *net.UDPAddr {
				return &net.UDPAddr{IP: net.IP{198, 51, 100, byte(n)}, Port: 112}
			}},
			{"IPv6 addresses with one port that differ in the last byte", true, func(n int) *net.UDPAddr {
				return &net.UDPAddr{IP: net.IP{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte(n)}, Port: 112}
			}},
		} {
			used := make([]int, count)

			for n := 0; n < addresses; n++ {
				address := test.address(n)
				queue := nets.workerQueue(nets.rawPacketsIncoming, address)

				// The same address again, and an IPv4 address in its 16 byte form.
				same := &net.UDPAddr{IP: slices.Clone(address.IP), Port: address.Port}
				if nets.workerQueue(nets.rawPacketsIncoming, same) != queue {
					t.Fatalf("%d workers, %s: the address %s has another worker the second time", count, test.name, address)
				}
				if nets.workerQueue(nets.rawPacketsIncoming, &net.UDPAddr{IP: address.IP.To16(), Port: address.Port}) != queue {
					t.Fatalf("%d workers, %s: the address %s has another worker in the 16 byte form", count, test.name, address)
				}

				used[slices.Index(nets.rawPacketsIncoming, queue)]++
			}

			// Each worker has between half and double of an even share of the addresses. 256 addresses spread less evenly: each worker has one of them at least.
			least, most := addresses/count/2, addresses/count*2
			if test.few {
				least, most = 1, addresses
			}

			for n, share := range used {
				if share < least || share > most {
					t.Errorf("%d workers, %s: worker %d has %d of %d addresses. All workers: %v", count, test.name, n, share, addresses, used)
				}
			}
		}
	}
}

// testRandomIP returns a random IP address of the size.
func testRandomIP(size int) (ip net.IP) {
	ip = make(net.IP, size)
	rand.Read(ip)

	// An IPv6 address that maps an IPv4 address counts as that IPv4 address.
	if size == net.IPv6len {
		ip[0] = 0x20
	}

	return ip
}

// TestPacketOrder checks that a peer processes the packets from one address in the order they arrived. It has 4 workers for command packets and 4 for lite packets.
func TestPacketOrder(t *testing.T) {
	testRootPeers(t)

	backend, network := testBackendWorkers(t, 0, 4)
	peer, privateKey, socket := testPeerSocket(t, backend, network)
	keyPair := testKeyPair(t, privateKey)

	// Each worker has a queue that holds 1000 packets.
	if len(backend.networks.rawPacketsIncoming) != 4 || len(backend.networks.litePacketsIncoming) != 4 {
		t.Fatalf("%d workers for command packets and %d for lite packets, expected 4 each", len(backend.networks.rawPacketsIncoming), len(backend.networks.litePacketsIncoming))
	}
	for _, queue := range slices.Concat(backend.networks.rawPacketsIncoming, backend.networks.litePacketsIncoming) {
		if cap(queue) != 1000 {
			t.Fatalf("the queue of a worker holds %d packets, expected 1000", cap(queue))
		}
	}

	// The sequence numbers of the command packets of the peer, in the order they are processed. The worker is held up for a millisecond at every 20th one before it is recorded.
	var mutex sync.Mutex
	var sequences []uint32

	backend.Filters.PacketIn = func(packet *protocol.PacketRaw, senderPublicKey ed25519.PublicKey, connection *Connection) {
		if !senderPublicKey.Equal(peer.PublicKey) {
			return
		} else if packet.Sequence%20 == 0 {
			time.Sleep(time.Millisecond)
		}

		mutex.Lock()
		sequences = append(sequences, packet.Sequence)
		mutex.Unlock()
	}

	// sendCommands sends count Pong messages with ascending sequence numbers and waits until they are processed. None is expected by the backend.
	sendCommands := func(name string, first uint32, count int) {
		mutex.Lock()
		sequences = nil
		mutex.Unlock()

		for n := 0; n < count; n++ {
			raw, err := protocol.PacketEncrypt(keyPair, backend.peerPublicKey, &protocol.PacketRaw{Protocol: protocol.ProtocolVersion, Command: protocol.CommandPong, Sequence: first + uint32(n)}, nil)
			if err != nil {
				t.Fatal(err)
			} else if _, err = socket.WriteToUDP(raw, network.address); err != nil {
				t.Fatal(err)
			}

			// The socket of the backend is not sent more than it buffers.
			if n%100 == 99 {
				time.Sleep(time.Millisecond)
			}
		}

		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			mutex.Lock()
			processed := slices.Clone(sequences)
			mutex.Unlock()

			if len(processed) == count {
				for n, sequence := range processed {
					if sequence != first+uint32(n) {
						t.Fatalf("%s: packet %d processed has the sequence number %d, expected %d", name, n, sequence, first+uint32(n))
					}
				}
				return
			} else if time.Now().After(deadline) {
				t.Fatalf("%s: %d of %d packets processed", name, len(processed), count)
			}
		}
	}

	sendCommands("command packets", 0, 500)

	// Lite packets: the data packets of a transfer in the order of their packet numbers. Its receiver acknowledges at once a data packet that does not follow the highest one received.
	// That acknowledgment packet lists more than one range. Processed in order, every acknowledgment packet lists the one range from 0.
	const dataPackets = 1000

	var acks, acksRanges int

	transfer := testRequestedTransfer(t, peer, true)
	transfer.receiver = pdt.NewReceiver(func(raw []byte) {
		ack, err := pdt.DecodeAck(raw)
		if err != nil {
			t.Errorf("lite packets: acknowledgment packet: %v", err)
			return
		}

		mutex.Lock()
		acks++
		if len(ack.Ranges) != 1 || ack.Ranges[0].First != 0 {
			acksRanges++
		}
		mutex.Unlock()
	})

	// A second transfer of the same peer holds up the worker: none of its data packets follows the highest one received, and the worker waits 2 milliseconds for each acknowledgment packet.
	stall := testRequestedTransfer(t, peer, true)
	stall.receiver = pdt.NewReceiver(func(raw []byte) { time.Sleep(2 * time.Millisecond) })

	sendLite := func(liteID protocol.LiteID, packetNumber uint64) {
		raw, err := protocol.PacketLiteEncrypt(keyPair, backend.peerPublicKey, liteID, pdt.EncodeData(false, packetNumber, packetNumber*10, make([]byte, 10)), nil)
		if err != nil {
			t.Fatal(err)
		} else if _, err = socket.WriteToUDP(raw, network.address); err != nil {
			t.Fatal(err)
		}
	}

	for n := 0; n < dataPackets; n++ {
		sendLite(transfer.liteID, uint64(n))

		if n%20 == 10 {
			sendLite(stall.liteID, uint64(n)*2)
		}
		if n%100 == 99 {
			time.Sleep(time.Millisecond)
		}
	}

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		stats, _ := transfer.ReceiverStats()

		if stats.PacketsReceived == dataPackets {
			mutex.Lock()
			t.Logf("%d data packets received, %d acknowledgment packets sent, %d of them list another range than the one from 0", stats.PacketsReceived, acks, acksRanges)
			if acksRanges != 0 || acks < dataPackets/10 {
				t.Errorf("lite packets: %d of %d acknowledgment packets list another range than the one from 0: the data packets were not processed in order", acksRanges, acks)
			}
			mutex.Unlock()
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("lite packets: %d of %d data packets received", stats.PacketsReceived, dataPackets)
		}
	}

	// A command packet whose bytes at the place of the Lite ID are a Lite ID in use goes to a worker for lite packets first, which hands it on. These bytes are the start of the Peer ID of the sender.
	var liteID protocol.LiteID
	copy(liteID[:], peer.PublicKey)
	otherPublicKey, _, _ := ed25519.GenerateKey(rand.Reader)

	if _, registered := backend.networks.LiteRouter.RegisterLiteID(liteID, otherPublicKey, nil, nil, time.Minute, nil); !registered {
		t.Fatal("Lite ID not registered")
	}

	sendCommands("command packets via the workers for lite packets", 1000, 500)
}
