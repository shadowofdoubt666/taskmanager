package security

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// IPExtractor resolves the real client IP while preventing header spoofing.
type IPExtractor struct {
	trusted       []netip.Prefix
	trustCFHeader bool
}

func NewIPExtractor(trusted []netip.Prefix, trustCFHeader bool) *IPExtractor {
	return &IPExtractor{
		trusted:       trusted,
		trustCFHeader: trustCFHeader,
	}
}

func (e *IPExtractor) isTrusted(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range e.trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIP returns the canonical string IP address of the remote client.
func (e *IPExtractor) ClientIP(r *http.Request) string {
	peerAddr, ok := parseHostAddr(r.RemoteAddr)
	if !ok {
		return "unknown"
	}
	peerAddr = peerAddr.Unmap()

	if !e.isTrusted(peerAddr) {
		return peerAddr.String()
	}

	if e.trustCFHeader {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if addr, err := netip.ParseAddr(cf); err == nil {
				return addr.Unmap().String()
			}
		}
	}

	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if addr, err := netip.ParseAddr(xri); err == nil {
			return addr.Unmap().String()
		}
	}

	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			candidate := strings.TrimSpace(parts[i])
			addr, err := netip.ParseAddr(candidate)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if !e.isTrusted(addr) {
				return addr.String()
			}
		}
	}

	return peerAddr.String()
}

func parseHostAddr(remoteAddr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}
