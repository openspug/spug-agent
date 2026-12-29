//go:build !linux

package helper

import "net"

// The privileged service only runs on Linux. Never skip peer authentication.
func peerUID(*net.UnixConn) int { return -1 }
