package proxy

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// SOCKS5 (RFC 1928), CONNECT only, no authentication.
const (
	socksOK           = 0x00
	socksNotAllowed   = 0x02
	socksHostUnreach  = 0x04
	socksRefused      = 0x05
	socksCmdNotSupp   = 0x07
	socksAddrNotSupp  = 0x08
	socksGeneralError = 0x01
)

func (p *Proxy) handleSOCKS(c net.Conn, br *bufio.Reader) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	noAuth := false
	for _, m := range methods {
		noAuth = noAuth || m == 0
	}
	if !noAuth {
		c.Write([]byte{5, 0xff})
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 {
		return
	}
	if req[1] != 1 {
		socksReply(c, socksCmdNotSupp)
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = netip.AddrFrom4([4]byte(b)).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = netip.AddrFrom16([16]byte(b)).String()
	case 3:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, l)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	default:
		socksReply(c, socksAddrNotSupp)
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(br, pb); err != nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(pb)))

	r, err := p.newRequest(c, net.JoinHostPort(host, port), "", "socks5")
	if err != nil {
		socksReply(c, socksGeneralError)
		return
	}
	up, f := p.connect(r)
	if f != nil {
		code := byte(socksNotAllowed)
		if f.code == "upstream_unreachable" {
			code = socksHostUnreach
		}
		socksReply(c, code)
		return
	}
	defer up.Close()
	if err := socksReply(c, socksOK); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	relay(c, br, up)
}

func socksReply(c net.Conn, code byte) error {
	_, err := c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	return err
}
