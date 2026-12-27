package network

import (
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"c2hunter/internal/models"
)

// KnownC2JA3 maps well-known C2 client JA3 hashes to descriptive labels.
var KnownC2JA3 = map[string]string{
	"a0e9f5d64349fb13191bc781f81f42e1": "Cobalt Strike (Default Java / Malleable)",
	"72a589da586844d7f0818ce684948eea": "Cobalt Strike (WinINET Beacon)",
	"6734f37431670b3ab4292b8f60f29984": "Trickbot / Malware TLS Client",
	"e7d705a3286e19ea42f587b344ee6865": "Sliver / Go TLS Client",
}

// KnownC2JA3S maps well-known C2 server JA3S hashes to descriptive labels.
var KnownC2JA3S = map[string]string{
	"ae4edc6faf64d08308082ad26be60767": "Cobalt Strike Team Server (Java)",
	"fd4bc6cea4877646ccd62f0792ec0b62": "Cobalt Strike / Metasploit Default TLS",
	"ec74a5c51106f0419184d0dd08fb05bc": "Sliver C2 (Golang TLS Server)",
}

// TLSFingerprint records an observed JA3 or JA3S fingerprint from a PCAP.
type TLSFingerprint struct {
	Type      string    `json:"type"` // "JA3" or "JA3S"
	Hash      string    `json:"hash"`
	Raw       string    `json:"raw"`
	SrcIP     string    `json:"src_ip"`
	DstIP     string    `json:"dst_ip"`
	DstPort   int       `json:"dst_port"`
	KnownC2   string    `json:"known_c2,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// DNSZeroAnomaly records a DNS A-record response resolving to 0.0.0.0 (Cobalt Strike DNS Beacon indicator).
type DNSZeroAnomaly struct {
	Domain    string    `json:"domain"`
	ClientIP  string    `json:"client_ip"`
	ServerIP  string    `json:"server_ip"`
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// PCAPResult summarizes all passive indicators extracted from a PCAP file.
type PCAPResult struct {
	PacketsProcessed int              `json:"packets_processed"`
	TLSFingerprints  []TLSFingerprint `json:"tls_fingerprints"`
	DNSZeroAnomalies []DNSZeroAnomaly `json:"dns_zero_anomalies"`
}

// AnalyzePCAP parses a standard libpcap (.pcap) file without CGO/libpcap dependencies,
// extracting TLS JA3/JA3S fingerprints and DNS 0.0.0.0 C2 beacon anomalies.
func AnalyzePCAP(path string) (*PCAPResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open pcap %s: %w", path, err)
	}
	defer f.Close()

	var gh [24]byte
	if _, err := io.ReadFull(f, gh[:]); err != nil {
		return nil, fmt.Errorf("read pcap global header: %w", err)
	}

	var bo binary.ByteOrder
	var nanoTS bool
	magic := binary.LittleEndian.Uint32(gh[0:4])
	switch magic {
	case 0xa1b2c3d4:
		bo = binary.LittleEndian
	case 0xa1b23c4d:
		bo = binary.LittleEndian
		nanoTS = true
	case 0xd4c3b2a1:
		bo = binary.BigEndian
	case 0x4d3cb2a1:
		bo = binary.BigEndian
		nanoTS = true
	default:
		return nil, fmt.Errorf("unsupported pcap magic 0x%08x (only standard .pcap is supported)", magic)
	}

	linkType := bo.Uint32(gh[20:24])
	res := &PCAPResult{}
	dnsMap := make(map[string]*DNSZeroAnomaly)

	var ph [16]byte
	for {
		_, err := io.ReadFull(f, ph[:])
		if err == io.EOF {
			break
		}
		if err != nil {
			return res, fmt.Errorf("read packet header: %w", err)
		}

		tsSec := int64(bo.Uint32(ph[0:4]))
		tsSub := int64(bo.Uint32(ph[4:8]))
		inclLen := bo.Uint32(ph[8:12])
		if inclLen > 65535*4 {
			return res, fmt.Errorf("packet length %d exceeds safety cap", inclLen)
		}

		pkt := make([]byte, inclLen)
		if _, err := io.ReadFull(f, pkt); err != nil {
			return res, fmt.Errorf("read packet payload: %w", err)
		}

		res.PacketsProcessed++
		var ts time.Time
		if nanoTS {
			ts = time.Unix(tsSec, tsSub).UTC()
		} else {
			ts = time.Unix(tsSec, tsSub*1000).UTC()
		}

		ipPayload := extractIPv4Packet(pkt, linkType)
		if len(ipPayload) < 20 {
			continue
		}
		if ipPayload[0]>>4 != 4 {
			continue
		}
		ihl := int(ipPayload[0]&0x0f) * 4
		if ihl < 20 || len(ipPayload) < ihl {
			continue
		}

		proto := ipPayload[9]
		srcIP := net.IP(ipPayload[12:16]).String()
		dstIP := net.IP(ipPayload[16:20]).String()
		l4 := ipPayload[ihl:]

		switch proto {
		case 6: // TCP -> inspect TLS ClientHello / ServerHello
			if len(l4) < 20 {
				continue
			}
			dstPort := int(binary.BigEndian.Uint16(l4[2:4]))
			dataOff := int(l4[12]>>4) * 4
			if dataOff < 20 || len(l4) <= dataOff {
				continue
			}
			app := l4[dataOff:]
			if fp, ok := parseTLSJA3OrJA3S(app, srcIP, dstIP, dstPort, ts); ok {
				res.TLSFingerprints = append(res.TLSFingerprints, fp)
			}

		case 17: // UDP -> inspect DNS responses for 0.0.0.0 A records
			if len(l4) < 8 {
				continue
			}
			srcPort := int(binary.BigEndian.Uint16(l4[0:2]))
			dstPort := int(binary.BigEndian.Uint16(l4[2:4]))
			if srcPort != 53 && dstPort != 53 {
				continue
			}
			dnsPayload := l4[8:]
			if domains := detectDNSZeroRecords(dnsPayload); len(domains) > 0 {
				for _, dom := range domains {
					key := srcIP + "|" + dstIP + "|" + dom
					if existing, ok := dnsMap[key]; ok {
						existing.Count++
						if ts.After(existing.LastSeen) {
							existing.LastSeen = ts
						}
					} else {
						dnsMap[key] = &DNSZeroAnomaly{
							Domain:    dom,
							ClientIP:  dstIP,
							ServerIP:  srcIP,
							Count:     1,
							FirstSeen: ts,
							LastSeen:  ts,
						}
					}
				}
			}
		}
	}

	for _, a := range dnsMap {
		res.DNSZeroAnomalies = append(res.DNSZeroAnomalies, *a)
	}
	return res, nil
}

// ToObservations converts PCAP findings into standard models.Observation records
// so they can be scored by the correlator and exported by the reporter.
func (r *PCAPResult) ToObservations() []models.Observation {
	var obs []models.Observation

	for _, fp := range r.TLSFingerprints {
		if fp.KnownC2 == "" {
			continue
		}
		targetIP := fp.DstIP
		if fp.Type == "JA3S" {
			targetIP = fp.SrcIP
		}
		obs = append(obs, models.Observation{
			Host: models.Host{
				IP:       targetIP,
				Ports:    []int{fp.DstPort},
				LastSeen: fp.Timestamp,
			},
			Signature: models.Signature{
				ID:       fmt.Sprintf("pcap-%s-%s", strings.ToLower(fp.Type), fp.Hash[:8]),
				Name:     fmt.Sprintf("PCAP %s Match (%s)", fp.Type, fp.KnownC2),
				Category: models.CategorySSL,
				Source:   "pcap",
				Score:    30,
				C2Family: fp.KnownC2,
			},
			Evidence: fmt.Sprintf("%s=%s (raw=%s)", fp.Type, fp.Hash, fp.Raw),
		})
	}

	for _, dns := range r.DNSZeroAnomalies {
		obs = append(obs, models.Observation{
			Host: models.Host{
				IP:       dns.ServerIP,
				Domains:  []string{dns.Domain},
				Ports:    []int{53},
				LastSeen: dns.LastSeen,
			},
			Signature: models.Signature{
				ID:       "pcap-dns-zero-response",
				Name:     "DNS 0.0.0.0 Beacon Response Anomaly",
				Category: models.CategoryHTTP,
				Source:   "pcap",
				Score:    30,
				C2Family: "Cobalt Strike",
			},
			Evidence: fmt.Sprintf("domain %s resolved to 0.0.0.0 (%d times, client=%s)", dns.Domain, dns.Count, dns.ClientIP),
		})
	}

	return obs
}

func extractIPv4Packet(pkt []byte, linkType uint32) []byte {
	switch linkType {
	case 1: // Ethernet
		if len(pkt) < 14 {
			return nil
		}
		etherType := binary.BigEndian.Uint16(pkt[12:14])
		offset := 14
		// Handle 802.1Q VLAN tag
		if etherType == 0x8100 && len(pkt) >= 18 {
			etherType = binary.BigEndian.Uint16(pkt[16:18])
			offset = 18
		}
		if etherType != 0x0800 {
			return nil
		}
		return pkt[offset:]
	case 101: // Raw IP
		return pkt
	case 113: // Linux cooked capture (SLL)
		if len(pkt) < 16 {
			return nil
		}
		if binary.BigEndian.Uint16(pkt[14:16]) != 0x0800 {
			return nil
		}
		return pkt[16:]
	default:
		return nil
	}
}

func parseTLSJA3OrJA3S(payload []byte, srcIP, dstIP string, dstPort int, ts time.Time) (TLSFingerprint, bool) {
	// TLS Record Header: ContentType(1)=0x16, Version(2), Length(2)
	if len(payload) < 9 || payload[0] != 0x16 {
		return TLSFingerprint{}, false
	}
	hsType := payload[5]
	hsLen := int(payload[6])<<16 | int(payload[7])<<8 | int(payload[8])
	if len(payload) < 9+hsLen {
		// Allow partial capture if enough handshake bytes exist
		hsLen = len(payload) - 9
	}
	body := payload[9 : 9+hsLen]

	switch hsType {
	case 0x01: // ClientHello -> JA3
		raw, ok := computeJA3Raw(body)
		if !ok {
			return TLSFingerprint{}, false
		}
		hash := md5Hex(raw)
		return TLSFingerprint{
			Type:      "JA3",
			Hash:      hash,
			Raw:       raw,
			SrcIP:     srcIP,
			DstIP:     dstIP,
			DstPort:   dstPort,
			KnownC2:   KnownC2JA3[hash],
			Timestamp: ts,
		}, true

	case 0x02: // ServerHello -> JA3S
		raw, ok := computeJA3SRaw(body)
		if !ok {
			return TLSFingerprint{}, false
		}
		hash := md5Hex(raw)
		return TLSFingerprint{
			Type:      "JA3S",
			Hash:      hash,
			Raw:       raw,
			SrcIP:     srcIP,
			DstIP:     dstIP,
			DstPort:   dstPort,
			KnownC2:   KnownC2JA3S[hash],
			Timestamp: ts,
		}, true
	}
	return TLSFingerprint{}, false
}

// computeJA3Raw builds "SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats".
func computeJA3Raw(body []byte) (string, bool) {
	// Version(2) + Random(32) + SessionIDLen(1)
	if len(body) < 35 {
		return "", false
	}
	tlsVer := binary.BigEndian.Uint16(body[0:2])
	pos := 34
	sessLen := int(body[pos])
	pos += 1 + sessLen
	if len(body) < pos+2 {
		return "", false
	}

	cipherLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if len(body) < pos+cipherLen {
		return "", false
	}
	var ciphers []string
	for i := 0; i+1 < cipherLen; i += 2 {
		c := binary.BigEndian.Uint16(body[pos+i : pos+i+2])
		if !isGREASE(c) {
			ciphers = append(ciphers, strconv.Itoa(int(c)))
		}
	}
	pos += cipherLen

	if len(body) < pos+1 {
		return "", false
	}
	compLen := int(body[pos])
	pos += 1 + compLen

	var exts, curves, pointFmts []string
	if len(body) >= pos+2 {
		extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		end := pos + extTotalLen
		if end > len(body) {
			end = len(body)
		}
		for pos+4 <= end {
			extType := binary.BigEndian.Uint16(body[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			pos += 4
			if pos+extLen > end {
				break
			}
			extData := body[pos : pos+extLen]
			pos += extLen

			if !isGREASE(extType) {
				exts = append(exts, strconv.Itoa(int(extType)))
			}
			if extType == 10 && len(extData) >= 2 { // supported_groups
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				for i := 2; i+1 < len(extData) && i < 2+listLen; i += 2 {
					g := binary.BigEndian.Uint16(extData[i : i+2])
					if !isGREASE(g) {
						curves = append(curves, strconv.Itoa(int(g)))
					}
				}
			} else if extType == 11 && len(extData) >= 1 { // ec_point_formats
				listLen := int(extData[0])
				for i := 1; i < len(extData) && i < 1+listLen; i++ {
					pointFmts = append(pointFmts, strconv.Itoa(int(extData[i])))
				}
			}
		}
	}

	raw := fmt.Sprintf("%d,%s,%s,%s,%s",
		tlsVer,
		strings.Join(ciphers, "-"),
		strings.Join(exts, "-"),
		strings.Join(curves, "-"),
		strings.Join(pointFmts, "-"),
	)
	return raw, true
}

// computeJA3SRaw builds "SSLVersion,Cipher,Extensions".
func computeJA3SRaw(body []byte) (string, bool) {
	// Version(2) + Random(32) + SessionIDLen(1)
	if len(body) < 35 {
		return "", false
	}
	tlsVer := binary.BigEndian.Uint16(body[0:2])
	pos := 34
	sessLen := int(body[pos])
	pos += 1 + sessLen
	if len(body) < pos+3 { // Cipher(2) + Compression(1)
		return "", false
	}
	cipher := binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 3

	var exts []string
	if len(body) >= pos+2 {
		extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
		pos += 2
		end := pos + extTotalLen
		if end > len(body) {
			end = len(body)
		}
		for pos+4 <= end {
			extType := binary.BigEndian.Uint16(body[pos : pos+2])
			extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
			pos += 4 + extLen
			if pos > end {
				break
			}
			if !isGREASE(extType) {
				exts = append(exts, strconv.Itoa(int(extType)))
			}
		}
	}

	return fmt.Sprintf("%d,%d,%s", tlsVer, cipher, strings.Join(exts, "-")), true
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// detectDNSZeroRecords parses a DNS response and returns queried/answered domains with A=0.0.0.0.
func detectDNSZeroRecords(msg []byte) []string {
	if len(msg) < 12 {
		return nil
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 { // QR bit must be 1 (response)
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if anCount == 0 {
		return nil
	}

	pos := 12
	var lastQuestion string
	for i := 0; i < qdCount; i++ {
		name, next, ok := readDNSName(msg, pos)
		if !ok || next+4 > len(msg) {
			return nil
		}
		lastQuestion = name
		pos = next + 4 // QTYPE(2) + QCLASS(2)
	}

	var zeroDomains []string
	for i := 0; i < anCount; i++ {
		name, next, ok := readDNSName(msg, pos)
		if !ok || next+10 > len(msg) {
			break
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdLen > len(msg) {
			break
		}
		// Type A (1) with 4-byte IPv4 == 0.0.0.0
		if rrType == 1 && rdLen == 4 &&
			msg[rdataStart] == 0 && msg[rdataStart+1] == 0 &&
			msg[rdataStart+2] == 0 && msg[rdataStart+3] == 0 {
			dom := name
			if dom == "" {
				dom = lastQuestion
			}
			zeroDomains = append(zeroDomains, dom)
		}
		pos = rdataStart + rdLen
	}
	return zeroDomains
}

func readDNSName(msg []byte, offset int) (string, int, bool) {
	var labels []string
	jumped := false
	nextPos := offset
	pos := offset

	for depth := 0; depth < 32; depth++ {
		if pos >= len(msg) {
			return "", 0, false
		}
		length := int(msg[pos])
		if length == 0 {
			if !jumped {
				nextPos = pos + 1
			}
			return strings.Join(labels, "."), nextPos, true
		}
		if length&0xc0 == 0xc0 { // compression pointer
			if pos+1 >= len(msg) {
				return "", 0, false
			}
			ptr := int(binary.BigEndian.Uint16(msg[pos:pos+2]) & 0x3fff)
			if !jumped {
				nextPos = pos + 2
				jumped = true
			}
			pos = ptr
			continue
		}
		pos++
		if pos+length > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[pos:pos+length]))
		pos += length
	}
	return "", 0, false
}
