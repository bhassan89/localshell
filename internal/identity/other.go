//go:build !darwin && !linux

package identity

import (
	"errors"
	"net/netip"
)

type unsupported struct{}

func NewSystem() System { return unsupported{} }

var errUnsupported = errors.New("process identity is not implemented on this OS")

func (unsupported) SocketOwner(netip.AddrPort, netip.AddrPort) (int, error) { return 0, errUnsupported }
func (unsupported) Parent(int) (int, error)                                 { return 0, errUnsupported }
func (unsupported) Exe(int) (string, error)                                 { return "", errUnsupported }
