package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type advertisement struct {
	Name string
	Host string
	Port int
}

func envString(name, fallback string) string {
	if value, ok := os.LookupEnv(name); ok {
		return value
	}
	return fallback
}

func envBool(name string, fallback bool) bool {
	value, ok := os.LookupEnv(name)
	if !ok {
		return fallback
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		log.Fatalf("invalid %s=%q: expected true or false", name, value)
	}
	return parsed
}

func loadDotEnv(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	for lineNumber, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(name) == "" {
			return fmt.Errorf("invalid %s line %d: expected NAME=value", path, lineNumber+1)
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		if _, exists := os.LookupEnv(name); !exists {
			if err := os.Setenv(name, value); err != nil {
				return fmt.Errorf("set %s: %w", name, err)
			}
		}
	}
	return nil
}

func envInt(name string, fallback int) int {
	value, ok := os.LookupEnv(name)
	if !ok {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		log.Fatalf("invalid %s=%q: expected an integer", name, value)
	}
	return parsed
}

func envDuration(name string, fallback time.Duration) time.Duration {
	value, ok := os.LookupEnv(name)
	if !ok {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		log.Fatalf("invalid %s=%q: expected a duration such as 2s", name, value)
	}
	return parsed
}

func withDefaultPort(address, defaultPort string) string {
	if _, _, err := net.SplitHostPort(address); err == nil {
		return address
	}
	if strings.Contains(address, ":") {
		return address
	}
	return net.JoinHostPort(address, defaultPort)
}

func buildPayload(name string, port int) []byte {
	const maxNameLength = 255
	if len(name) > maxNameLength {
		name = name[:maxNameLength]
	}

	payload := []byte{0xF2, 0x03, 0x00, 0x00}
	payload = append(payload, byte(port), byte(port>>8), 0x00, 0x00)
	payload = append(payload, byte(len(name)))
	payload = append(payload, name...)

	const host = "TerrariaProxy"
	payload = append(payload, byte(len(host)))
	payload = append(payload, host...)
	payload = append(payload, 'h', 0x10, 0x01, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00)
	return payload
}

func broadcastPacket(conn net.PacketConn, payload []byte, port int, dump *pcapDump) error {
	broadcasts, err := interfaceBroadcasts()
	if err != nil {
		return err
	}
	for _, address := range broadcasts {
		destination := &net.UDPAddr{IP: address, Port: port}
		if _, err := conn.WriteTo(payload, destination); err != nil {
			return fmt.Errorf("send LAN discovery to %s:%d: %w", address, port, err)
		}
		if dump != nil {
			if err := dump.recordUDP(conn.LocalAddr(), destination, payload); err != nil {
				log.Printf("write UDP pcap record: %v", err)
			}
		}
	}
	return nil
}

func interfaceBroadcasts() ([]net.IP, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}
	var broadcasts []net.IP
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addrs {
			ip, network, err := net.ParseCIDR(address.String())
			if err != nil || ip.To4() == nil || len(network.Mask) != net.IPv4len {
				continue
			}
			ip = ip.To4()
			broadcasts = append(broadcasts, net.IPv4(
				ip[0]|^network.Mask[0],
				ip[1]|^network.Mask[1],
				ip[2]|^network.Mask[2],
				ip[3]|^network.Mask[3],
			))
		}
	}
	if len(broadcasts) == 0 {
		return nil, errors.New("no active non-loopback IPv4 broadcast address found")
	}
	return broadcasts, nil
}

type pcapDump struct {
	file *os.File
	mu   sync.Mutex
}

func newPcapDump(path string) (*pcapDump, error) {
	file, err := os.Create(path)
	if err != nil {
		return nil, fmt.Errorf("create pcap file: %w", err)
	}
	header := []byte{
		0xd4, 0xc3, 0xb2, 0xa1,
		0x02, 0x00, 0x04, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0xff, 0xff, 0x00, 0x00,
		0x65, 0x00, 0x00, 0x00,
	}
	if _, err := file.Write(header); err != nil {
		file.Close()
		return nil, fmt.Errorf("write pcap header: %w", err)
	}
	return &pcapDump{file: file}, nil
}

func (d *pcapDump) close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.file == nil {
		return nil
	}
	err := d.file.Close()
	d.file = nil
	return err
}

func (d *pcapDump) record(packet []byte) error {
	now := time.Now()
	record := make([]byte, 16+len(packet))
	binary.LittleEndian.PutUint32(record[0:4], uint32(now.Unix()))
	binary.LittleEndian.PutUint32(record[4:8], uint32(now.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(record[8:12], uint32(len(packet)))
	binary.LittleEndian.PutUint32(record[12:16], uint32(len(packet)))
	copy(record[16:], packet)

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.file == nil {
		return nil
	}
	_, err := d.file.Write(record)
	return err
}

func (d *pcapDump) recordTCP(src, dst net.Addr, payload []byte) error {
	srcIP, srcPort, ok := tcpEndpoint(src)
	if !ok {
		return nil
	}
	dstIP, dstPort, ok := tcpEndpoint(dst)
	if !ok {
		return nil
	}
	packet := makeIPv4Packet(6, srcIP, dstIP, 20+len(payload))
	tcp := packet[20:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	tcp[12] = 0x50
	tcp[13] = 0x18
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	binary.BigEndian.PutUint16(tcp[16:18], transportChecksum(packet[12:20], packet[20:], 6))
	return d.record(packet)
}

func (d *pcapDump) recordUDP(src, dst net.Addr, payload []byte) error {
	srcIP, srcPort, ok := udpEndpoint(src)
	if !ok {
		return nil
	}
	dstIP, dstPort, ok := udpEndpoint(dst)
	if !ok {
		return nil
	}
	packet := makeIPv4Packet(17, srcIP, dstIP, 8+len(payload))
	udp := packet[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	binary.BigEndian.PutUint16(udp[6:8], transportChecksum(packet[12:20], udp, 17))
	return d.record(packet)
}

func tcpEndpoint(address net.Addr) (net.IP, uint16, bool) {
	tcp, ok := address.(*net.TCPAddr)
	if !ok || tcp.IP.To4() == nil {
		return nil, 0, false
	}
	return tcp.IP.To4(), uint16(tcp.Port), true
}

func udpEndpoint(address net.Addr) (net.IP, uint16, bool) {
	udp, ok := address.(*net.UDPAddr)
	if !ok || udp.IP.To4() == nil {
		return nil, 0, false
	}
	return udp.IP.To4(), uint16(udp.Port), true
}

func makeIPv4Packet(protocol byte, src, dst net.IP, transportLength int) []byte {
	packet := make([]byte, 20+transportLength)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8] = 64
	packet[9] = protocol
	copy(packet[12:16], src.To4())
	copy(packet[16:20], dst.To4())
	binary.BigEndian.PutUint16(packet[10:12], checksum(packet[:20]))
	return packet
}

func transportChecksum(srcDst []byte, transport []byte, protocol byte) uint16 {
	sum := uint32(protocol) + uint32(len(transport))
	for i := 0; i+1 < len(srcDst); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(srcDst[i : i+2]))
	}
	for i := 0; i+1 < len(transport); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(transport[i : i+2]))
	}
	if len(transport)%2 != 0 {
		sum += uint32(transport[len(transport)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + sum>>16
	}
	return ^uint16(sum)
}

func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + sum>>16
	}
	return ^uint16(sum)
}

func main() {
	if err := loadDotEnv(".env"); err != nil {
		log.Fatal(err)
	}

	var (
		listen        = flag.String("listen", envString("TERRARIA_LISTEN", ":7777"), "TCP address exposed to Terraria clients")
		upstream      = flag.String("upstream", envString("TERRARIA_UPSTREAM", ""), "TShock/another Terraria server address, for example 127.0.0.1:7778")
		name          = flag.String("name", envString("TERRARIA_NAME", "Terraria server"), "name used in LAN advertisements")
		advertiseIP   = flag.String("advertise-ip", envString("TERRARIA_ADVERTISE_IP", ""), "IPv4 address included in advertisements; detected when empty")
		discovery     = flag.Bool("discovery", envBool("TERRARIA_DISCOVERY", true), "send the proxy's documented UDP LAN beacon")
		discoveryPort = flag.Int("discovery-port", envInt("TERRARIA_DISCOVERY_PORT", 8888), "UDP port used by console LAN discovery")
		interval      = flag.Duration("discovery-interval", envDuration("TERRARIA_DISCOVERY_INTERVAL", time.Second), "LAN beacon interval")
		pcapEnabled   = flag.Bool("pcap", envBool("PCAP", false), "write TCP/UDP traffic to a pcap file")
		pcapPath      = flag.String("pcap-file", envString("PCAP_FILE", ""), "pcap output path; defaults to terraria-<timestamp>.pcap")
	)
	flag.Parse()

	if *upstream == "" {
		fmt.Fprintln(os.Stderr, "-upstream is required")
		flag.Usage()
		os.Exit(2)
	}
	*upstream = withDefaultPort(*upstream, "7777")
	var dump *pcapDump
	if *pcapEnabled {
		path := *pcapPath
		if path == "" {
			path = filepath.Join("dump", "terraria-"+time.Now().Format("20060102-150405")+".pcap")
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			log.Fatalf("create pcap directory: %v", err)
		}
		var dumpErr error
		dump, dumpErr = newPcapDump(path)
		if dumpErr != nil {
			log.Fatal(dumpErr)
		}
		defer func() {
			if err := dump.close(); err != nil {
				log.Printf("close pcap file: %v", err)
			}
		}()
		log.Printf("pcap capture enabled: %s", path)
	}

	port, err := portFromAddress(*listen)
	if err != nil {
		log.Fatalf("invalid -listen: %v", err)
	}
	host := *advertiseIP
	if host == "" {
		host, err = localIPv4()
		if err != nil {
			log.Fatalf("detecting local IPv4: %v", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen on %s: %v", *listen, err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	if *discovery {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := beaconLoop(ctx, *discoveryPort, advertisement{Name: *name, Host: host, Port: port}, *interval, dump); err != nil && !errors.Is(err, context.Canceled) {
				log.Printf("LAN beacon stopped: %v", err)
			}
		}()
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	log.Printf("proxy listening on %s, forwarding to %s", *listen, *upstream)
	for {
		client, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Printf("accept: %v", err)
			continue
		}
		log.Printf("TCP client connected from %s to %s", client.RemoteAddr(), client.LocalAddr())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := proxy(ctx, client, *upstream, dump); err != nil {
				log.Printf("%s: %v", client.RemoteAddr(), err)
			}
		}()
	}
	wg.Wait()
}

func proxy(ctx context.Context, client net.Conn, upstream string, dump *pcapDump) error {
	defer client.Close()
	server, err := net.Dial("tcp", upstream)
	if err != nil {
		return fmt.Errorf("connect upstream: %w", err)
	}
	defer server.Close()

	errs := make(chan error, 2)
	go copyDirection(errs, server, client, dump)
	go copyDirection(errs, client, server, dump)
	go func() {
		<-ctx.Done()
		_ = client.Close()
		_ = server.Close()
	}()
	firstErr := <-errs
	secondErr := <-errs
	if firstErr != nil {
		return firstErr
	}
	return secondErr
}

func copyDirection(errs chan<- error, dst, src net.Conn, dump *pcapDump) {
	buffer := make([]byte, 32*1024)
	for {
		read, readErr := src.Read(buffer)
		if read > 0 {
			if _, err := dst.Write(buffer[:read]); err != nil {
				errs <- err
				return
			}
			if dump != nil {
				if err := dump.recordTCP(src.RemoteAddr(), dst.RemoteAddr(), buffer[:read]); err != nil {
					log.Printf("write TCP pcap record: %v", err)
				}
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				readErr = nil
			}
			if tcp, ok := dst.(*net.TCPConn); ok {
				_ = tcp.CloseWrite()
			}
			errs <- readErr
			return
		}
	}
}

func beaconLoop(ctx context.Context, port int, ad advertisement, interval time.Duration, dump *pcapDump) error {
	if interval <= 0 {
		return errors.New("discovery interval must be positive")
	}
	if port < 1 || port > 65535 {
		return errors.New("discovery port must be between 1 and 65535")
	}
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return fmt.Errorf("open LAN discovery socket: %w", err)
	}
	defer conn.Close()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	send := func() error {
		return broadcastPacket(conn, buildPayload(ad.Name, ad.Port), port, dump)
	}
	if err := send(); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := send(); err != nil {
				return err
			}
		}
	}
}

func portFromAddress(address string) (int, error) {
	_, portText, err := net.SplitHostPort(address)
	if err != nil {
		return 0, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("port must be between 1 and 65535")
	}
	return port, nil
}

func localIPv4() (string, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && ip.To4() != nil {
				return ip.String(), nil
			}
		}
	}
	return "", errors.New("no active non-loopback IPv4 address found; pass -advertise-ip")
}
