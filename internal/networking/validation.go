package networking

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// ValidateUpstream rejects targets that make a manually configured service an SSRF primitive.
func ValidateUpstream(raw string, allowPrivate, allowLoopback bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("url scheme must be http or https")
	}
	if u.User != nil {
		return nil, fmt.Errorf("upstream credentials are not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("hostname is required")
	}
	if strings.EqualFold(host, "localhost") && !allowLoopback {
		return nil, fmt.Errorf("loopback targets require explicit override")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.IsLoopback() && !allowLoopback {
			return nil, fmt.Errorf("loopback targets require explicit override")
		}
		if (ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast()) && !allowPrivate {
			return nil, fmt.Errorf("private or special targets require explicit override")
		}
		if ip.String() == "169.254.169.254" {
			return nil, fmt.Errorf("cloud metadata targets are never allowed")
		}
	}
	if strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return nil, fmt.Errorf("localhost targets are not allowed")
	}
	return u, nil
}
func ClientIP(remote string, forwarded string, trusted []netip.Prefix) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, p := range trusted {
		if p.Contains(ip) && forwarded != "" {
			first := strings.TrimSpace(strings.Split(forwarded, ",")[0])
			return netip.ParseAddr(first)
		}
	}
	return ip, nil
}
func Allowed(ip netip.Addr, allowed, denied []netip.Prefix) bool {
	for _, p := range denied {
		if p.Contains(ip) {
			return false
		}
	}
	if len(allowed) == 0 {
		return true
	}
	for _, p := range allowed {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
