//go:build darwin || linux || freebsd || netbsd || openbsd

package discover

import (
	"net"
	"syscall"
)

// multicastControl pins outgoing multicast to one interface, so an SSDP
// search leaves the interface the user selected instead of the default route.
func multicastControl(ip net.IP) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			var addr [4]byte
			copy(addr[:], ip.To4())
			serr = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, addr)
		}); err != nil {
			return err
		}
		return serr
	}
}
