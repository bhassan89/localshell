package identity

import (
	"net/netip"
	"testing"
)

// The procfs parsers are pure; they are tested on every OS.
func TestParseStatPPID(t *testing.T) {
	ppid, err := parseStatPPID("1234 (my (odd) name) S 77 1234 1234 0 -1")
	if err != nil || ppid != 77 {
		t.Fatalf("got %d %v", ppid, err)
	}
}

func TestFindInode(t *testing.T) {
	table := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9C40 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 55555 1 0000000000000000 20 4 30 10 -1
   1: 0100007F:C350 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 66666 1 0000000000000000 20 4 30 10 -1
`
	client := netip.MustParseAddrPort("127.0.0.1:40000")
	server := netip.MustParseAddrPort("127.0.0.1:50000")
	if got := findInode(table, client, server); got != "55555" {
		t.Fatalf("inode %q, want 55555", got)
	}
}
