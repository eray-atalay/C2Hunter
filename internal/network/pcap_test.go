package network

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzePCAPJA3JA3SAndDNSZero(t *testing.T) {
	pcapPath := filepath.Join(t.TempDir(), "sample.pcap")

	var buf bytes.Buffer
	// Write standard little-endian PCAP global header (linktype 1 = Ethernet)
	gh := make([]byte, 24)
	binary.LittleEndian.PutUint32(gh[0:4], 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(gh[4:6], 2)
	binary.LittleEndian.PutUint16(gh[6:8], 4)
	binary.LittleEndian.PutUint32(gh[16:20], 65535)
	binary.LittleEndian.PutUint32(gh[20:24], 1)
	buf.Write(gh)

	// 1. TLS ClientHello (TLS 1.2 0x0303, GREASE + cipher 0xc02f, ext 10 & 11)
	clientHello := buildMinimalClientHello()
	writePCAPPacket(&buf, buildEthIPv4TCP("10.0.0.5", "203.0.113.50", 54321, 443, clientHello))

	// 2. TLS ServerHello (TLS 1.2 0x0303, cipher 0xc02f, ext 0xff01)
	serverHello := buildMinimalServerHello()
	writePCAPPacket(&buf, buildEthIPv4TCP("203.0.113.50", "10.0.0.5", 443, 54321, serverHello))

	// 3. DNS response returning A = 0.0.0.0 for beacon.c2.invalid
	dnsResp := buildDNSZeroResponse("beacon.c2.invalid")
	writePCAPPacket(&buf, buildEthIPv4UDP("203.0.113.53", "10.0.0.5", 53, 41234, dnsResp))

	if err := os.WriteFile(pcapPath, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write sample pcap: %v", err)
	}

	res, err := AnalyzePCAP(pcapPath)
	if err != nil {
		t.Fatalf("AnalyzePCAP failed: %v", err)
	}

	if res.PacketsProcessed != 3 {
		t.Fatalf("expected 3 packets processed, got %d", res.PacketsProcessed)
	}
	if len(res.TLSFingerprints) != 2 {
		t.Fatalf("expected 2 TLS fingerprints (JA3 + JA3S), got %d", len(res.TLSFingerprints))
	}

	ja3 := res.TLSFingerprints[0]
	if ja3.Type != "JA3" || ja3.Raw != "771,49199,10-11,23,0" {
		t.Errorf("unexpected JA3 result: %+v", ja3)
	}

	ja3s := res.TLSFingerprints[1]
	if ja3s.Type != "JA3S" || ja3s.Raw != "771,49199,65281" {
		t.Errorf("unexpected JA3S result: %+v", ja3s)
	}

	if len(res.DNSZeroAnomalies) != 1 {
		t.Fatalf("expected 1 DNS 0.0.0.0 anomaly, got %d", len(res.DNSZeroAnomalies))
	}
	if res.DNSZeroAnomalies[0].Domain != "beacon.c2.invalid" || res.DNSZeroAnomalies[0].ServerIP != "203.0.113.53" {
		t.Errorf("unexpected DNS 0.0.0.0 anomaly: %+v", res.DNSZeroAnomalies[0])
	}

	obs := res.ToObservations()
	if len(obs) != 1 || obs[0].Signature.ID != "pcap-dns-zero-response" {
		t.Errorf("expected 1 DNS observation from PCAP, got %+v", obs)
	}
}

func writePCAPPacket(buf *bytes.Buffer, pkt []byte) {
	ph := make([]byte, 16)
	binary.LittleEndian.PutUint32(ph[0:4], 1766830000)
	binary.LittleEndian.PutUint32(ph[8:12], uint32(len(pkt)))
	binary.LittleEndian.PutUint32(ph[12:16], uint32(len(pkt)))
	buf.Write(ph)
	buf.Write(pkt)
}

func buildEthIPv4TCP(src, dst string, srcPort, dstPort uint16, app []byte) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+20+len(app)))
	ip[9] = 6 // TCP
	copy(ip[12:16], net.ParseIP(src).To4())
	copy(ip[16:20], net.ParseIP(dst).To4())

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 0x50 // 20-byte header

	var out bytes.Buffer
	out.Write(eth)
	out.Write(ip)
	out.Write(tcp)
	out.Write(app)
	return out.Bytes()
}

func buildEthIPv4UDP(src, dst string, srcPort, dstPort uint16, app []byte) []byte {
	eth := make([]byte, 14)
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)

	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+8+len(app)))
	ip[9] = 17 // UDP
	copy(ip[12:16], net.ParseIP(src).To4())
	copy(ip[16:20], net.ParseIP(dst).To4())

	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(app)))

	var out bytes.Buffer
	out.Write(eth)
	out.Write(ip)
	out.Write(udp)
	out.Write(app)
	return out.Bytes()
}

func buildMinimalClientHello() []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // TLS 1.2 (771)
	body.Write(make([]byte, 32))   // Random
	body.WriteByte(0)              // Session ID len 0
	// Ciphers: GREASE (0x0a0a) + TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f = 49199)
	body.Write([]byte{0x00, 0x04, 0x0a, 0x0a, 0xc0, 0x2f})
	body.Write([]byte{0x01, 0x00}) // Compression methods

	var exts bytes.Buffer
	// Extension 10 (supported_groups): curve 23 (secp256r1)
	exts.Write([]byte{0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x17})
	// Extension 11 (ec_point_formats): 0 (uncompressed)
	exts.Write([]byte{0x00, 0x0b, 0x00, 0x02, 0x01, 0x00})

	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(exts.Len()))
	body.Write(extLen[:])
	body.Write(exts.Bytes())

	return wrapTLSHandshake(0x01, body.Bytes())
}

func buildMinimalServerHello() []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // TLS 1.2 (771)
	body.Write(make([]byte, 32))   // Random
	body.WriteByte(0)              // Session ID len 0
	body.Write([]byte{0xc0, 0x2f}) // Cipher 49199
	body.WriteByte(0)              // Compression 0
	// Extensions: 0xff01 (65281 renegotiation_info)
	body.Write([]byte{0x00, 0x05, 0xff, 0x01, 0x00, 0x01, 0x00})

	return wrapTLSHandshake(0x02, body.Bytes())
}

func wrapTLSHandshake(hsType byte, body []byte) []byte {
	hsLen := len(body)
	hs := make([]byte, 4+hsLen)
	hs[0] = hsType
	hs[1] = byte(hsLen >> 16)
	hs[2] = byte(hsLen >> 8)
	hs[3] = byte(hsLen)
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func buildDNSZeroResponse(domain string) []byte {
	var msg bytes.Buffer
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], 0x1234) // ID
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180) // Standard response
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[6:8], 1)      // ANCOUNT=1
	msg.Write(hdr)

	// Question
	for _, label := range bytes.Split([]byte(domain), []byte(".")) {
		msg.WriteByte(byte(len(label)))
		msg.Write(label)
	}
	msg.WriteByte(0)
	msg.Write([]byte{0x00, 0x01, 0x00, 0x01}) // QTYPE=A, QCLASS=IN

	// Answer (pointer to offset 12 = 0xc00c)
	msg.Write([]byte{0xc0, 0x0c})
	msg.Write([]byte{0x00, 0x01, 0x00, 0x01}) // TYPE=A, CLASS=IN
	msg.Write([]byte{0x00, 0x00, 0x00, 0x05}) // TTL=5
	msg.Write([]byte{0x00, 0x04})             // RDLENGTH=4
	msg.Write([]byte{0x00, 0x00, 0x00, 0x00}) // RDATA=0.0.0.0

	return msg.Bytes()
}
