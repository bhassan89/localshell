package linux

import "runtime"

// A classic BPF instruction (struct sock_filter).
type sockFilter struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

const (
	bpfLD                 = 0x00
	bpfW                  = 0x00
	bpfABS                = 0x20
	bpfJMP                = 0x05
	bpfJEQ                = 0x10
	bpfK                  = 0x00
	bpfRET                = 0x06
	bpfALU                = 0x04
	bpfAND                = 0x50
	seccompRetAllow       = 0x7fff0000
	seccompRetKillProcess = 0x80000000
	seccompRetErrno       = 0x00050000
	eperm                 = 1

	auditArchAmd64 = 0xC000003E
	auditArchArm64 = 0xC00000B7

	afUnix     = 1
	afInet     = 2
	afInet6    = 10
	sockStream = 1

	offNr   = 0
	offArch = 4
	offArg0 = 16
	offArg1 = 24
)

func ld(off uint32) sockFilter              { return sockFilter{bpfLD | bpfW | bpfABS, 0, 0, off} }
func jeq(k uint32, jt, jf uint8) sockFilter { return sockFilter{bpfJMP | bpfJEQ | bpfK, jt, jf, k} }
func ret(k uint32) sockFilter               { return sockFilter{bpfRET | bpfK, 0, 0, k} }

// SeccompProgram returns a filter that confines socket creation, or nil
// when the architecture is not supported (seccomp is best-effort; Landlock
// already restricts TCP). It allows AF_UNIX (filesystem sockets are governed
// by Landlock), allows only stream sockets on AF_INET/AF_INET6 (this removes
// UDP, ICMP and raw sockets, so DNS cannot bypass the proxy) and fails every
// other family (netlink, packet, ...) with EPERM. A syscall made under a
// foreign ABI (32-bit or x32 on amd64) kills the process.
func SeccompProgram() []sockFilter { return seccompFor(runtime.GOARCH) }

func seccompFor(goarch string) []sockFilter {
	var arch, sysSocket uint32
	switch goarch {
	case "amd64":
		arch, sysSocket = auditArchAmd64, 41
	case "arm64":
		arch, sysSocket = auditArchArm64, 198
	default:
		return nil
	}
	deny := ret(seccompRetErrno | eperm)
	p := []sockFilter{
		/* 0 */ ld(offArch),
		/* 1 */ jeq(arch, 1, 0),
		/* 2 */ ret(seccompRetKillProcess),
		/* 3 */ ld(offNr),
		/* 4 */ jeq(sysSocket, 0, 9), // not socket -> 14 allow
		/* 5 */ ld(offArg0),
		/* 6 */ jeq(afUnix, 7, 0), // -> 14 allow
		/* 7 */ jeq(afInet, 1, 0), // -> 9
		/* 8 */ jeq(afInet6, 0, 4), // -> 9, else 13 deny
		/* 9 */ ld(offArg1),
		/* 10 */ {bpfALU | bpfAND | bpfK, 0, 0, 0xf},
		/* 11 */ jeq(sockStream, 2, 0), // -> 14 allow
		/* 12 */ deny,
		/* 13 */ deny,
		/* 14 */ ret(seccompRetAllow),
	}
	return p
}
