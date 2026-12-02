//go:build !(darwin || linux || freebsd || netbsd || openbsd)

package discover

import (
	"net"
	"syscall"
)

// multicastControl is a no-op where IP_MULTICAST_IF has no portable syscall
// wrapper. The socket is still bound to the interface address, and multicast
// follows the route table.
func multicastControl(ip net.IP) func(network, address string, c syscall.RawConn) error {
	return nil
}
