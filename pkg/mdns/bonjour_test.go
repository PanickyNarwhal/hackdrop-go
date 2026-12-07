package mdns

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func listenLocalUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func readPacket(t *testing.T, conn *net.UDPConn) ([]byte, *net.UDPAddr) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 9000)
	n, src, err := conn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return buf[:n], src
}

func companionLinkResponse(name string) []byte {
	var pkt bytes.Buffer
	_ = binary.Write(&pkt, binary.BigEndian, [6]uint16{0, 0x8400, 0, 1, 0, 0})
	encodeDNSName(&pkt, CompanionLinkService)
	var rdata bytes.Buffer
	encodeDNSName(&rdata, name+"."+CompanionLinkService)
	writeResourceRecordHeader(&pkt, 12, 0x0001, 120, uint16(rdata.Len()))
	pkt.Write(rdata.Bytes())
	return pkt.Bytes()
}

func TestAnnounceUsesMulticastSocket(t *testing.T) {
	e := NewEngine("abc123", "Test PC", "Windows", 8770, nil)
	receiver := listenLocalUDP(t)

	// with no port-5353 socket registered nothing should be sent
	e.announce(false, receiver.LocalAddr().(*net.UDPAddr), nil, net.IPv4(127, 0, 0, 1))
	_ = receiver.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, err := receiver.ReadFromUDP(make([]byte, 100)); err == nil {
		t.Fatal("announcement was sent without a multicast socket")
	}

	mcastStandIn := listenLocalUDP(t)
	e.setMulticastConn(false, mcastStandIn)
	e.announce(false, receiver.LocalAddr().(*net.UDPAddr), nil, net.IPv4(127, 0, 0, 1))
	pkt, src := readPacket(t, receiver)
	if src.Port != mcastStandIn.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("announcement came from port %d, want the multicast socket's port %d", src.Port, mcastStandIn.LocalAddr().(*net.UDPAddr).Port)
	}

	peer := parseDNSResponseRecords(pkt, src, nil)
	if peer == nil || peer.HandoffOnly || peer.Port != 8770 || peer.InstanceID != "abc123" {
		t.Fatalf("own announcement parsed wrong: %+v", peer)
	}
}

func TestCompanionLinkOnlyIsHandoffOnly(t *testing.T) {
	src := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 20), Port: 5353}
	peer := parseDNSResponseRecords(companionLinkResponse("Isaacs MacBook Pro"), src, nil)
	if peer == nil {
		t.Fatal("expected a peer")
	}
	if !peer.HandoffOnly {
		t.Fatalf("companion-link only response should be HandoffOnly: %+v", peer)
	}
	if peer.DisplayName != "Isaacs MacBook Pro" {
		t.Fatalf("display name = %q", peer.DisplayName)
	}
}

func TestHandoffUpdateKeepsAirDropInfo(t *testing.T) {
	e := NewEngine("self", "Test PC", "Windows", 8770, nil)
	e.UpsertPeer(PeerService{
		InstanceID: "mac1",
		IPv4Addr:   "192.168.1.20",
		Port:       51234,
		Transport:  "AirDrop Bonjour (_airdrop._tcp)",
	})
	e.UpsertPeer(PeerService{
		InstanceID:  "apple-192.168.1.20",
		IPv4Addr:    "192.168.1.20",
		Port:        8770,
		HandoffOnly: true,
		Transport:   "Handoff only (not AirDrop-reachable)",
	})

	peers := e.Peers()
	if len(peers) != 1 {
		t.Fatalf("expected 1 merged peer, got %d", len(peers))
	}
	p := peers[0]
	if p.HandoffOnly || p.Port != 51234 || p.Transport != "AirDrop Bonjour (_airdrop._tcp)" {
		t.Fatalf("handoff update overwrote AirDrop info: %+v", p)
	}
}
