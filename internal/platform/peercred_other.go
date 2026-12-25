//go:build unix && !linux

package platform

import "net"

// peerCred is not implemented outside Linux yet (macOS: LOCAL_PEERCRED).
func peerCred(*net.UnixConn) (pid, uid int, ok bool) { return 0, 0, false }
