package networkdiscovery

import (
	"encoding/binary"
	"fmt"
	"net"
)

// SplitCIDR partitions an IPv4 network into aligned sub-CIDRs of the given
// chunkPrefix. If chunkPrefix is smaller than the base network prefix, the
// base prefix is used. Returns a slice of *net.IPNet representing the chunks.
func SplitCIDR(base *net.IPNet, chunkPrefix int) ([]*net.IPNet, error) {
	if base == nil {
		return nil, fmt.Errorf("base network is nil")
	}
	ones, bits := base.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("only IPv4 supported")
	}
	if chunkPrefix < ones {
		chunkPrefix = ones
	}
	if chunkPrefix > 32 {
		return nil, fmt.Errorf("invalid chunk prefix")
	}

	// number of chunks = 2^(chunkPrefix - ones)
	n := 1 << uint(chunkPrefix-ones)

	baseIP := binary.BigEndian.Uint32(base.IP.To4())
	step := uint32(1) << uint(32-chunkPrefix)

	out := make([]*net.IPNet, 0, n)
	for i := 0; i < n; i++ {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, baseIP+uint32(i)*step)
		_, subnet, err := net.ParseCIDR(fmt.Sprintf("%s/%d", ip.String(), chunkPrefix))
		if err != nil {
			return nil, err
		}
		out = append(out, subnet)
	}
	return out, nil
}
