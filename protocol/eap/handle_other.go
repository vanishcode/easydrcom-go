//go:build !linux && !darwin

package eap

import (
	"fmt"
	"net"
	"runtime"
)

func openPacketHandle(string, net.HardwareAddr) (packetHandle, error) {
	return nil, fmt.Errorf("802.1X is unsupported on %s (requires Linux or macOS)", runtime.GOOS)
}
