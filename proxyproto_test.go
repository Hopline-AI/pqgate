package main

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// feed returns one end of a pipe whose other end writes in, n bytes per write, and then closes.
func feed(t *testing.T, in string, n int) net.Conn {
	a, b := net.Pipe()
	a.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { a.Close() })
	go func() {
		defer b.Close()
		for len(in) > 0 {
			k := min(n, len(in))
			if _, err := b.Write([]byte(in[:k])); err != nil {
				return
			}
			in = in[k:]
		}
	}()
	return a
}

func tcpPair(t *testing.T) (client, server net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if client, err = net.Dial("tcp", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if server, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close(); server.Close() })
	client.SetDeadline(time.Now().Add(5 * time.Second))
	server.SetDeadline(time.Now().Add(5 * time.Second))
	return client, server
}

func v2hdr(cmd, fam byte, block string) string {
	return proxyV2Sig + string([]byte{cmd, fam, byte(len(block) >> 8), byte(len(block))}) + block
}

var (
	ip4 = "\xc0\x00\x02\x01\xc6\x33\x64\x02\xdc\x04\x01\xbb" // 192.0.2.1:56324 -> 198.51.100.2:443
	ip6 = "\x20\x01\x0d\xb8" + strings.Repeat("\x00", 11) + "\x01" +
		"\x20\x01\x0d\xb8" + strings.Repeat("\x00", 11) + "\x02" + "\xff\xff\x00\x50" // [2001:db8::1]:65535 -> [2001:db8::2]:80
)

func TestReadProxyHeader(t *testing.T) {
	for _, tc := range []struct{ name, in, src, dst string }{
		{"v1 tcp4", "PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\n", "192.0.2.1:56324", "198.51.100.2:443"},
		{"v1 tcp6", "PROXY TCP6 2001:db8::1 2001:db8::2 65535 0\r\n", "[2001:db8::1]:65535", "[2001:db8::2]:0"},
		{"v1 unknown", "PROXY UNKNOWN\r\n", "pipe", "pipe"},
		{"v1 unknown 107 bytes", "PROXY UNKNOWN " + strings.Repeat("x", 91) + "\r\n", "pipe", "pipe"},
		{"v2 ipv4", v2hdr(0x21, 0x11, ip4), "192.0.2.1:56324", "198.51.100.2:443"},
		{"v2 ipv6", v2hdr(0x21, 0x21, ip6), "[2001:db8::1]:65535", "[2001:db8::2]:80"},
		{"v2 local", v2hdr(0x20, 0x00, ""), "pipe", "pipe"},
		{"v2 local with block", v2hdr(0x20, 0x11, ip4), "pipe", "pipe"},
		{"v2 tlvs", v2hdr(0x21, 0x11, ip4+"\x01\x00\x02h2\x04\x00\x00"), "192.0.2.1:56324", "198.51.100.2:443"},
		{"v2 4096 byte block", v2hdr(0x21, 0x11, ip4+"\x04\x0f\xf1"+strings.Repeat("\x00", 4081)), "192.0.2.1:56324", "198.51.100.2:443"},
		{"v2 unspec", v2hdr(0x21, 0x00, ""), "pipe", "pipe"},
		{"v2 udp4", v2hdr(0x21, 0x12, ip4), "pipe", "pipe"},
		{"v2 unix", v2hdr(0x21, 0x31, strings.Repeat("\x00", 216)), "pipe", "pipe"},
	} {
		for _, n := range []int{1, len(tc.in) + 5} { // byte by byte, and header plus payload in one write
			c, err := readProxyHeader(feed(t, tc.in+"hello", n))
			if err != nil {
				t.Errorf("%s/%d: %v", tc.name, n, err)
				continue
			}
			got, err := io.ReadAll(c)
			if err != nil || string(got) != "hello" || c.RemoteAddr().String() != tc.src || c.LocalAddr().String() != tc.dst {
				t.Errorf("%s/%d: %s -> %s, payload %q, %v", tc.name, n, c.RemoteAddr(), c.LocalAddr(), got, err)
			}
		}
	}
}

func TestReadProxyHeaderRejects(t *testing.T) {
	for _, in := range []string{
		"",
		"hello",
		"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
		"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03",
		"PROXY\r\n",
		"PROXY garbage\r\n",
		"proxy TCP4 192.0.2.1 198.51.100.2 56324 443\r\n",
		"PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\n",
		"PROXY TCP4 192.0.2.1 198.51.100.2 56324 443",
		"PROXY TCP4 192.0.2.1 198.51.100.2 56324\r\n",
		"PROXY TCP4 192.0.2.1 198.51.100.2 56324 443 \r\n",
		"PROXY TCP4  192.0.2.1 198.51.100.2 56324 443\r\n",
		"PROXY TCP4 192.0.2.1 198.51.100.2 65536 443\r\n",
		"PROXY TCP4 192.0.2.1 198.51.100.2 -1 443\r\n",
		"PROXY TCP4 192.0.2.1 198.51.100.2 +80 443\r\n",
		"PROXY TCP4 192.0.2.1 198.51.100.2 080 443\r\n",
		"PROXY TCP4 192.0.2.1 198.51.100.2 0x50 443\r\n",
		"PROXY TCP4 192.0.2.1 198.51.100.2 1_0 443\r\n",
		"PROXY TCP4 192.0.2.1 198.51.100.2  443\r\n",
		"PROXY TCP4 2001:db8::1 2001:db8::2 80 443\r\n",
		"PROXY TCP4 ::ffff:192.0.2.1 198.51.100.2 80 443\r\n",
		"PROXY TCP4 192.0.2.01 198.51.100.2 80 443\r\n",
		"PROXY TCP6 192.0.2.1 198.51.100.2 80 443\r\n",
		"PROXY TCP6 fe80::1%eth0 2001:db8::2 80 443\r\n",
		"PROXY UDP4 192.0.2.1 198.51.100.2 80 443\r\n",
		"PROXY UNKNOWN " + strings.Repeat("x", 92) + "\r\n", // 108 bytes
		"PROXY UNKNOWN" + strings.Repeat(" ", 200),
		v2hdr(0x21, 0x11, ip4)[:15],
		v2hdr(0x21, 0x11, ip4)[:20],
		v2hdr(0x21, 0x11, ip4[:6]),
		v2hdr(0x21, 0x21, ip4),
		v2hdr(0x21, 0x31, ip6),
		strings.Replace(v2hdr(0x21, 0x11, ip4), "QUIT", "QUIX", 1),
		v2hdr(0x11, 0x11, ip4),
		v2hdr(0x31, 0x11, ip4),
		v2hdr(0x22, 0x11, ip4),
		v2hdr(0x21, 0x13, ip4),
		v2hdr(0x21, 0x41, ip4),
		v2hdr(0x21, 0x11, ip4+strings.Repeat("\x00", 4085)), // 4097 byte block
	} {
		if c, err := readProxyHeader(feed(t, in, len(in)+1)); err == nil {
			t.Errorf("accepted %.60q as %s -> %s", in, c.RemoteAddr(), c.LocalAddr())
		}
	}
	if _, err := readProxyHeader(feed(t, "", 1)); !errors.Is(err, io.EOF) {
		t.Errorf("empty connection: %v, want io.EOF", err)
	}
	if _, err := readProxyHeader(feed(t, "PROXY TCP4", 1)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("truncated header: %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestProxyHeaderRoundTrip(t *testing.T) {
	tcp := func(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }
	max6 := "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535" // the longest v1 line
	for _, tc := range []struct {
		src, dst net.Addr
		want     string // RemoteAddr and LocalAddr read back
	}{
		{tcp("192.0.2.1:56324"), tcp("198.51.100.2:443"), "192.0.2.1:56324 198.51.100.2:443"},
		{tcp("[2001:db8::1]:1"), tcp("[2001:db8::2]:0"), "[2001:db8::1]:1 [2001:db8::2]:0"},
		{tcp(max6), tcp(max6), max6 + " " + max6},
		{&net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1}, tcp("198.51.100.2:2"), "192.0.2.1:1 198.51.100.2:2"},
		{tcp("[fe80::1%eth0]:1"), tcp("[fe80::2]:2"), "[fe80::1]:1 [fe80::2]:2"},
		{tcp("192.0.2.1:1"), tcp("[2001:db8::2]:2"), "pipe pipe"},
		{&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 2}, "pipe pipe"},
		{&net.TCPAddr{Port: 1}, tcp("192.0.2.1:1"), "pipe pipe"},
		{nil, nil, "pipe pipe"},
	} {
		for v, unknown := range map[int]string{1: "PROXY UNKNOWN\r\n", 2: v2hdr(0x20, 0, "")} {
			var b strings.Builder
			if err := writeProxyHeader(&b, v, tc.src, tc.dst); err != nil {
				t.Fatal(err)
			}
			if tc.want == "pipe pipe" && b.String() != unknown {
				t.Errorf("v%d %v -> %v: wrote %q, want %q", v, tc.src, tc.dst, b.String(), unknown)
			}
			c, err := readProxyHeader(feed(t, b.String(), b.Len()))
			if err != nil {
				t.Errorf("v%d %v -> %v: %q: %v", v, tc.src, tc.dst, b.String(), err)
				continue
			}
			if got := c.RemoteAddr().String() + " " + c.LocalAddr().String(); got != tc.want {
				t.Errorf("v%d %v -> %v: read back %s, want %s", v, tc.src, tc.dst, got, tc.want)
			}
		}
	}
	if err := writeProxyHeader(io.Discard, 3, nil, nil); err == nil {
		t.Error("version 3 accepted")
	}
}

func TestProxyConnCloseWrite(t *testing.T) {
	client, server := tcpPair(t)
	if err := writeProxyHeader(client, 1, client.LocalAddr(), client.RemoteAddr()); err != nil {
		t.Fatal(err)
	}
	c, err := readProxyHeader(server)
	if err != nil {
		t.Fatal(err)
	}
	if c.RemoteAddr().String() != client.LocalAddr().String() {
		t.Errorf("RemoteAddr %s, want %s", c.RemoteAddr(), client.LocalAddr())
	}
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(client); err != nil || len(b) != 0 {
		t.Fatalf("client read %q, %v; want EOF", b, err)
	}
	client.Write([]byte("still open"))
	client.(*net.TCPConn).CloseWrite()
	if b, err := io.ReadAll(c); err != nil || string(b) != "still open" {
		t.Errorf("server read %q, %v after its CloseWrite", b, err)
	}

	// Without CloseWrite underneath, CloseWrite closes.
	c, err = readProxyHeader(feed(t, "PROXY UNKNOWN\r\n", 64))
	if err != nil {
		t.Fatal(err)
	}
	c.(interface{ CloseWrite() error }).CloseWrite()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("read after CloseWrite on a pipe: %v, want io.ErrClosedPipe", err)
	}
}

// firstWrite prepends p to the first Write, so the header shares a segment with what follows.
type firstWrite struct {
	net.Conn
	p []byte
}

func (c *firstWrite) Write(b []byte) (int, error) {
	if c.p == nil {
		return c.Conn.Write(b)
	}
	_, err := c.Conn.Write(append(c.p, b...))
	c.p = nil
	return len(b), err
}

func TestTLSOverProxyHeader(t *testing.T) {
	p := newPKI(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{p.pair("srv", "localhost")}}
	client, server := tcpPair(t)
	var hdr bytes.Buffer
	writeProxyHeader(&hdr, 2, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 56324}, client.RemoteAddr())

	addr := make(chan string, 1)
	go func() {
		defer close(addr)
		c, err := readProxyHeader(server)
		if err != nil {
			return
		}
		addr <- c.RemoteAddr().String()
		s := tls.Server(c, cfg)
		buf := make([]byte, 4)
		if _, err := io.ReadFull(s, buf); err == nil {
			s.Write(buf)
		}
	}()

	tc := tls.Client(&firstWrite{client, hdr.Bytes()}, &tls.Config{RootCAs: p.pool, ServerName: "localhost"})
	if _, err := tc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(tc, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q, %v", buf, err)
	}
	if a := <-addr; a != "192.0.2.1:56324" {
		t.Errorf("RemoteAddr %q", a)
	}
}

func FuzzReadProxyHeader(f *testing.F) {
	for _, s := range []string{
		"PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\nhello",
		"PROXY TCP6 2001:db8::1 2001:db8::2 65535 0\r\n",
		"PROXY UNKNOWN\r\n",
		v2hdr(0x21, 0x11, ip4) + "hello",
		v2hdr(0x21, 0x21, ip6),
		v2hdr(0x20, 0x00, ""),
		v2hdr(0x21, 0x11, ip4+"\x01\x00\x02h2"),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := readProxyHeader(feed(t, string(in), 7))
		if err != nil {
			return
		}
		rest, err := io.ReadAll(c)
		if err != nil || !bytes.HasSuffix(in, rest) {
			t.Fatalf("%q: payload %q, %v", in, rest, err)
		}
		_ = c.RemoteAddr().String() + c.LocalAddr().String()
	})
}
