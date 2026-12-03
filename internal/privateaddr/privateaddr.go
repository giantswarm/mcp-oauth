// Package privateaddr is the address policy for hosts an operator lists as
// allowed to resolve to private addresses (CIMD, redirect URI and JWKS host
// lists), and the host key those lists are matched on.
package privateaddr

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// CheckListedHost returns an error naming the first address in ips that a
// listed host may not resolve to: one that restricted refuses and that is not
// private or shared (RFC 1918, RFC 4193 or RFC 6598, an IPv4 address in IPv6
// form checked as IPv4). restricted is the guard the operation applies to an
// unlisted host, so a listed host is never refused an address an unlisted
// host may reach, and gains only RFC 1918, RFC 4193 and RFC 6598, except
// cloud credential services.
func CheckListedHost(host string, ips []net.IP, restricted func(net.IP) bool) error {
	for _, ip := range ips {
		address, valid := netip.AddrFromSlice(ip)
		address = address.Unmap()
		shared := valid && sharedAddressSpace.Contains(address)
		if restricted(ip) && (cloudCredentialAddresses[address] || (!ip.IsPrivate() && !shared)) {
			return fmt.Errorf("listed host %q resolved to %s, which a private-IP host list does not allow (only RFC 1918, RFC 4193 and RFC 6598 are lifted, except cloud credential services)", host, ip)
		}
	}
	return nil
}

var (
	sharedAddressSpace = netip.MustParsePrefix("100.64.0.0/10")
	// These credential services occupy private or shared address space rather
	// than the link-local ranges the address guard always refuses.
	cloudCredentialAddresses = map[netip.Addr]bool{
		netip.MustParseAddr("100.100.100.200"): true, // Alibaba Cloud instance metadata.
		netip.MustParseAddr("fd00:ec2::254"):   true, // AWS EC2 instance metadata.
		netip.MustParseAddr("fd00:ec2::23"):    true, // AWS EKS Pod Identity.
		netip.MustParseAddr("fd20:ce::254"):    true, // Google Cloud instance metadata.
	}
)

// HostKey is the form a host takes when matched against a private-IP host
// list: lowercased, with one trailing dot removed. It is never used to decide
// whether two redirect URIs or client IDs are equal.
func HostKey(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// HostSet is a set of host keys.
type HostSet map[string]struct{}

// NewHostSet returns the host keys of every entry in lists.
func NewHostSet(lists ...[]string) HostSet {
	set := HostSet{}
	for _, list := range lists {
		for _, host := range list {
			if key := HostKey(host); key != "" {
				set[key] = struct{}{}
			}
		}
	}
	return set
}

// Contains reports whether host's key is in the set.
func (s HostSet) Contains(host string) bool {
	_, ok := s[HostKey(host)]
	return ok
}
