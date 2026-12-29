package helper

import (
	"net"
	"os"
	"syscall"
	"testing"
)

func TestPeerCredentials(t *testing.T) {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(pair[1])
	f := os.NewFile(uintptr(pair[0]), "helper-test")
	defer f.Close()
	conn, err := net.FileConn(f)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if uid := peerUID(conn.(*net.UnixConn)); uid != os.Geteuid() {
		t.Fatalf("wrong peer UID %d", uid)
	}
}
