package drcom

import "net"

// U62Dealer implements the DrCOM U62.R0 protocol (keep-alive only).
type U62Dealer struct {
	*keepAlive
}

// NewU62Dealer retains the MAC parameter for compatibility. U62 uses only the IP.
func NewU62Dealer(_ net.HardwareAddr, ip net.IP, gatewayIP string, gatewayPort int, udpTimeout int) (*U62Dealer, error) {
	k, err := newKeepAlive(ip, gatewayIP, gatewayPort, udpTimeout)
	if err != nil {
		return nil, err
	}
	return &U62Dealer{k}, nil
}
