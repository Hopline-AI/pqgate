package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// PROXY protocol v1 and v2: https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt

const proxyV2Sig = "\r\n\r\n\x00\r\nQUIT\n"

// proxyConn reports the addresses a PROXY header carried and returns any bytes read past the header first.
type proxyConn struct {
	net.Conn
	rest     []byte
	src, dst net.Addr
}

func (c *proxyConn) Read(p []byte) (int, error) {
	if len(c.rest) == 0 {
		return c.Conn.Read(p)
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *proxyConn) RemoteAddr() net.Addr { return c.src }
func (c *proxyConn) LocalAddr() net.Addr  { return c.dst }

func (c *proxyConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}

// readProxyHeader reads a PROXY v1 or v2 header from c (the caller sets a read deadline) and returns c
// reporting the addresses it carries; UNKNOWN, LOCAL and non-TCP headers keep c's own. A connection
// closed before sending anything fails with io.EOF, a truncated header with io.ErrUnexpectedEOF.
func readProxyHeader(c net.Conn) (net.Conn, error) {
	r := bufio.NewReaderSize(c, 107) // the longest v1 header
	b, err := r.Peek(1)
	if err != nil {
		return nil, fmt.Errorf("proxy header: %w", err)
	}
	var src, dst net.Addr
	switch b[0] {
	case 'P':
		src, dst, err = readProxyV1(r)
	case '\r':
		src, dst, err = readProxyV2(r)
	default:
		err = errors.New("missing")
	}
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, fmt.Errorf("proxy header: %w", err)
	}
	pc := &proxyConn{Conn: c, src: c.RemoteAddr(), dst: c.LocalAddr()}
	if src != nil {
		pc.src, pc.dst = src, dst
	}
	pc.rest, _ = r.Peek(r.Buffered())
	return pc, nil
}

func readProxyV1(r *bufio.Reader) (net.Addr, net.Addr, error) {
	line, err := r.ReadSlice('\n')
	if err == bufio.ErrBufferFull {
		return nil, nil, errors.New("v1 header over 107 bytes")
	}
	if err != nil {
		return nil, nil, err
	}
	s, ok := strings.CutSuffix(string(line), "\r\n")
	f := strings.Split(s, " ")
	if ok && len(f) >= 2 && f[0] == "PROXY" && f[1] == "UNKNOWN" {
		return nil, nil, nil
	}
	if !ok || len(f) != 6 || f[0] != "PROXY" || f[1] != "TCP4" && f[1] != "TCP6" {
		return nil, nil, fmt.Errorf("bad v1 header %q", line)
	}
	src, err1 := proxyV1Addr(f[2], f[4], f[1] == "TCP4")
	dst, err2 := proxyV1Addr(f[3], f[5], f[1] == "TCP4")
	return src, dst, errors.Join(err1, err2)
}

func proxyV1Addr(ip, port string, v4 bool) (net.Addr, error) {
	a, err := netip.ParseAddr(ip)
	p, perr := strconv.ParseUint(port, 10, 16)
	if err != nil || perr != nil || a.Is4() != v4 || a.Zone() != "" || len(port) > 1 && port[0] == '0' {
		return nil, fmt.Errorf("bad v1 address %q port %q", ip, port)
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(a, uint16(p))), nil
}

func readProxyV2(r *bufio.Reader) (net.Addr, net.Addr, error) {
	var h [16]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[14:]))
	if string(h[:12]) != proxyV2Sig || h[12]>>4 != 2 || h[12]&0xf > 1 || n > 4096 {
		return nil, nil, fmt.Errorf("bad v2 header %x", h)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, nil, err
	}
	if h[12]&0xf == 0 { // LOCAL: the address block is ignored
		return nil, nil, nil
	}
	fam := int(h[13] >> 4)
	if fam > 3 || h[13]&0xf > 2 || n < [...]int{0, 12, 36, 216}[fam] {
		return nil, nil, fmt.Errorf("bad v2 family %#x with %d address bytes", h[13], n)
	}
	if h[13] != 0x11 && h[13] != 0x21 { // UNSPEC, UDP, unix
		return nil, nil, nil
	}
	k := 4
	if fam == 2 {
		k = 16
	}
	return proxyV2Addr(b[:k], b[2*k:]), proxyV2Addr(b[k:2*k], b[2*k+2:]), nil
}

func proxyV2Addr(ip, port []byte) net.Addr {
	a, _ := netip.AddrFromSlice(ip)
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(a, binary.BigEndian.Uint16(port)))
}

// writeProxyHeader writes a PROXY header of the given version for a TCP connection from src to dst.
// Other addresses, or mixed families, give "PROXY UNKNOWN" (v1) or a LOCAL header (v2).
func writeProxyHeader(w io.Writer, version int, src, dst net.Addr) error {
	s, d := proxyAddrPort(src), proxyAddrPort(dst)
	four := s.Addr().Is4() && d.Addr().Is4()
	tcp := four || s.Addr().Is6() && d.Addr().Is6()
	var b []byte
	switch {
	case version == 1 && !tcp:
		b = []byte("PROXY UNKNOWN\r\n")
	case version == 1:
		fam := "TCP6"
		if four {
			fam = "TCP4"
		}
		b = fmt.Appendf(nil, "PROXY %s %s %s %d %d\r\n", fam, s.Addr(), d.Addr(), s.Port(), d.Port())
	case version == 2 && !tcp:
		b = append([]byte(proxyV2Sig), 0x20, 0x00, 0, 0)
	case version == 2:
		fam := byte(0x21)
		if four {
			fam = 0x11
		}
		b = append([]byte(proxyV2Sig), 0x21, fam, 0, 0)
		b = append(append(b, s.Addr().AsSlice()...), d.Addr().AsSlice()...)
		b = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, s.Port()), d.Port())
		binary.BigEndian.PutUint16(b[14:], uint16(len(b)-16))
	default:
		return fmt.Errorf("proxy header: unsupported version %d", version)
	}
	_, err := w.Write(b)
	return err
}

// proxyAddrPort returns a's address and port with IPv4-mapped addresses unmapped and the zone dropped;
// it is invalid when a is not a *net.TCPAddr with an IP.
func proxyAddrPort(a net.Addr) netip.AddrPort {
	t, _ := a.(*net.TCPAddr)
	ap := t.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
}
