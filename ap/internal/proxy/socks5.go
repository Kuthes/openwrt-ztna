package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/openwrt-appgate/appgate/internal/config"
	"github.com/openwrt-appgate/appgate/internal/policy"
)

const (
	socksVersion = 0x05
	authUserPass = 0x02
	authNoAccept = 0xFF
	authSubVer   = 0x01

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSucceeded       = 0x00
	repGeneralFailure  = 0x01
	repNotAllowed      = 0x02
	repHostUnreachable = 0x04
	repConnRefused     = 0x05
	repCmdNotSupported = 0x07
	repAtypNotSupport  = 0x08
)

// SOCKS5Server implements RFC 1928 CONNECT + RFC 1929 username/password auth + Policy Engine.
type SOCKS5Server struct {
	cfg    *config.Config
	dialer *SafeDialer
	policy *policy.Engine
	logger *log.Logger
}

// NewSOCKS5Server constructs a SOCKS5 server.
func NewSOCKS5Server(cfg *config.Config, dialer *SafeDialer, eng *policy.Engine, logger *log.Logger) *SOCKS5Server {
	if dialer == nil {
		dialer = NewSafeDialer(cfg)
	}
	if eng == nil {
		eng, _ = policy.NewEngine(cfg, nil)
	}
	if eng != nil {
		dialer.SetOnResolve(eng.RecordDNS)
	}
	if logger == nil {
		logger = log.Default()
	}
	return &SOCKS5Server{cfg: cfg, dialer: dialer, policy: eng, logger: logger}
}

// Serve accepts connections on ln until ctx is cancelled or ln is closed.
func (s *SOCKS5Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handleConn(ctx, conn)
	}
}

func remoteHostIP(remote net.Addr) string {
	if remote == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		host = remote.String()
	}
	return strings.TrimPrefix(host, "::ffff:")
}

func sendSOCKSReply(w io.Writer, rep byte, local net.Addr) {
	ip4 := net.IPv4zero.To4()
	var port uint16
	if ta, ok := local.(*net.TCPAddr); ok {
		if v4 := ta.IP.To4(); v4 != nil {
			ip4 = v4
		}
		port = uint16(ta.Port)
	}
	var resp [10]byte
	resp[0] = socksVersion
	resp[1] = rep
	resp[2] = 0x00
	resp[3] = atypIPv4
	copy(resp[4:8], ip4)
	binary.BigEndian.PutUint16(resp[8:10], port)
	_, _ = w.Write(resp[:])
}

func (s *SOCKS5Server) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))

	// 1. Greeting & method selection (RFC 1928)
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socksVersion || hdr[1] == 0 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	hasUserPass := false
	for _, m := range methods {
		if m == authUserPass {
			hasUserPass = true
			break
		}
	}
	if !hasUserPass {
		_, _ = client.Write([]byte{socksVersion, authNoAccept})
		return
	}
	if _, err := client.Write([]byte{socksVersion, authUserPass}); err != nil {
		return
	}

	// 2. Username/Password subnegotiation (RFC 1929)
	var ahdr [2]byte
	if _, err := io.ReadFull(client, ahdr[:]); err != nil {
		return
	}
	if ahdr[0] != authSubVer {
		_, _ = client.Write([]byte{authSubVer, 0x01})
		return
	}
	uname := make([]byte, ahdr[1])
	if _, err := io.ReadFull(client, uname); err != nil {
		return
	}
	var plen [1]byte
	if _, err := io.ReadFull(client, plen[:]); err != nil {
		return
	}
	passwd := make([]byte, plen[0])
	if _, err := io.ReadFull(client, passwd); err != nil {
		return
	}

	clientIP := remoteHostIP(client.RemoteAddr())
	if s.policy == nil {
		_, _ = client.Write([]byte{authSubVer, 0x01})
		return
	}
	acc, authErr := s.policy.AuthAccount(string(uname), string(passwd), clientIP)
	if authErr != nil {
		_, _ = client.Write([]byte{authSubVer, 0x01})
		if s.cfg.LogProxy {
			s.logger.Printf("socks5 auth-fail %s user=%q (%v)", client.RemoteAddr(), string(uname), authErr)
		}
		return
	}
	if _, err := client.Write([]byte{authSubVer, 0x00}); err != nil {
		return
	}

	// 3. CONNECT request
	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil {
		return
	}
	if req[0] != socksVersion {
		return
	}
	if req[1] != cmdConnect {
		sendSOCKSReply(client, repCmdNotSupported, nil)
		return
	}

	var dstHost string
	switch req[3] {
	case atypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		dstHost = net.IP(ip[:]).String()
	case atypDomain:
		var dlen [1]byte
		if _, err := io.ReadFull(client, dlen[:]); err != nil {
			return
		}
		dom := make([]byte, dlen[0])
		if _, err := io.ReadFull(client, dom); err != nil {
			return
		}
		dstHost = string(dom)
	case atypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		if s.cfg.ProxyDialNetwork() == "tcp4" {
			var p [2]byte
			_, _ = io.ReadFull(client, p[:])
			sendSOCKSReply(client, repAtypNotSupport, nil)
			return
		}
		dstHost = net.IP(ip[:]).String()
	default:
		sendSOCKSReply(client, repAtypNotSupport, nil)
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	dport := binary.BigEndian.Uint16(portBuf[:])

	// 4. Policy profile check before dialing upstream
	if ok, reason := s.policy.Authorize(ctx, acc, policy.DataplaneSOCKS5, dstHost, "", dport, "tcp"); !ok {
		sendSOCKSReply(client, repNotAllowed, nil)
		if s.cfg.LogProxy {
			s.logger.Printf("socks5 policy-denied %s user=%q profile=%q -> %s:%d (%s)",
				client.RemoteAddr(), acc.Username, acc.ProfileName, dstHost, dport, reason)
		}
		return
	}

	// 5. Dial upstream (remote DNS happens here)
	upstream, _, err := s.dialer.DialContext(ctx, dstHost, dport)
	if err != nil {
		rep := mapDialErrorToSOCKS(err)
		sendSOCKSReply(client, rep, nil)
		if s.cfg.LogProxy {
			s.logger.Printf("socks5 %s -> %s:%d err=%v", client.RemoteAddr(), dstHost, dport, err)
		}
		return
	}
	defer upstream.Close()

	sendSOCKSReply(client, repSucceeded, upstream.LocalAddr())
	_ = client.SetDeadline(time.Time{})
	if s.cfg.LogProxy {
		s.logger.Printf("socks5 %s user=%q -> %s:%d ok", client.RemoteAddr(), acc.Username, dstHost, dport)
	}
	RelayWithUsage(client, upstream, client.RemoteAddr().String(), dstHost)
}

func mapDialErrorToSOCKS(err error) byte {
	if errors.Is(err, ErrTargetBlocked) {
		return repNotAllowed
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return repConnRefused
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return repHostUnreachable
	}
	return repGeneralFailure
}
