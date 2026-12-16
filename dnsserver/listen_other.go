//go:build !unix

package dnsserver

import "net"

func newListenConfig() net.ListenConfig {
	return net.ListenConfig{}
}
