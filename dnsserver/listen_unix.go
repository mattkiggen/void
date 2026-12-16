//go:build unix

package dnsserver

import (
	"net"
	"syscall"
)

// newListenConfig returns a ListenConfig that sets SO_REUSEADDR on both UDP
// and TCP sockets so Void can bind a specific interface IP (e.g. a static LAN
// IP on port 53) even when another process such as macOS mDNSResponder (started
// by Colima/vz/vmnet) holds a wildcard *:53 listener, while still rejecting
// duplicate binds to the exact same address.
func newListenConfig() net.ListenConfig {
	return net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
}
