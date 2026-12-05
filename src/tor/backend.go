package tor

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/pires/go-proxyproto"
)

// Backend owns the loopback-only PROXY-protocol listener for the hidden service.
type Backend struct {
	listener net.Listener
	server   *http.Server
	address  string
}

type identityListener struct{ net.Listener }
type identityConn struct {
	net.Conn
	identity string
}

func (l identityListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	identity := "tor"
	if proxyConn, ok := conn.(*proxyproto.Conn); ok {
		if header := proxyConn.ProxyHeader(); header != nil {
			if tcp, ok := header.SourceAddr.(*net.TCPAddr); ok && tcp.IP.To16() != nil {
				identity = "tor:" + strconv.FormatUint(uint64(binary.BigEndian.Uint32(tcp.IP.To16()[12:])), 10)
			}
		}
	}
	return identityConn{Conn: conn, identity: identity}, nil
}

func (c identityConn) RemoteAddr() net.Addr { return identityAddr(c.identity) }

type identityAddr string

func (a identityAddr) Network() string { return "tor" }
func (a identityAddr) String() string  { return string(a) }

func startBackend(handler http.Handler) (*Backend, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	proxy := &proxyproto.Listener{Listener: ln, ConnPolicy: func(options proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
		peer := options.Upstream
		ip, _, err := net.SplitHostPort(peer.String())
		if err != nil {
			return proxyproto.REJECT, err
		}
		addr, err := netip.ParseAddr(ip)
		if err != nil || !addr.IsLoopback() {
			return proxyproto.REJECT, fmt.Errorf("PROXY peer is not loopback")
		}
		return proxyproto.REQUIRE, nil
	}}
	srv := &http.Server{Handler: handler}
	identity := identityListener{Listener: proxy}
	b := &Backend{listener: identity, server: srv, address: ln.Addr().String()}
	go func() { _ = srv.Serve(identity) }()
	return b, nil
}

func (b *Backend) Close() error {
	if b == nil {
		return nil
	}
	return b.server.Close()
}

func (b *Backend) Port() int {
	if b == nil {
		return 0
	}
	_, p, err := net.SplitHostPort(b.address)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

// CircuitIdentity extracts Tor's low 32-bit circuit id from PROXY v1 source data.
func CircuitIdentity(source string) string {
	fields := strings.Fields(source)
	if len(fields) < 3 || fields[0] != "PROXY" || fields[1] != "TCP6" {
		return "tor"
	}
	parts := strings.Split(fields[2], ":")
	if len(parts) != 8 {
		return "tor"
	}
	var words [8]uint16
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 16, 16)
		if err != nil {
			return "tor"
		}
		words[i] = uint16(n)
	}
	var bytes [16]byte
	for i, word := range words {
		binary.BigEndian.PutUint16(bytes[i*2:], word)
	}
	return "tor:" + strconv.FormatUint(uint64(binary.BigEndian.Uint32(bytes[12:])), 10)
}
