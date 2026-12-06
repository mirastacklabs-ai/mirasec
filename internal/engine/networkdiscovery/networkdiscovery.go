package networkdiscovery

import (
	"context"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	nmap "github.com/mirastacklabs-ai/mirasec/internal/thirdparty/nmap"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// expandCIDR returns a slice of IP strings covered by the provided IP network.
func expandCIDR(ipNet *net.IPNet) []string {
	ips := []string{}
	// Convert network IP to big.Int
	ones, bits := ipNet.Mask.Size()
	if bits == 0 {
		return ips
	}
	// number of addresses = 2^(bits-ones)
	hostBits := uint(bits - ones)
	if hostBits > 32 && bits == 32 {
		// defensive: avoid accidental overflow
		return ips
	}
	count := new(big.Int).Lsh(big.NewInt(1), hostBits)

	start := ipToBigInt(ipNet.IP)
	for i := big.NewInt(0); i.Cmp(count) < 0; i.Add(i, big.NewInt(1)) {
		cur := new(big.Int).Add(start, i)
		ip := bigIntToIP(cur, bits)
		ips = append(ips, ip.String())
	}
	return ips
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			break
		}
	}
}

func ipToBigInt(ip net.IP) *big.Int {
	ip = ip.To16()
	bi := big.NewInt(0)
	bi.SetBytes(ip)
	return bi
}

func bigIntToIP(bi *big.Int, bits int) net.IP {
	// produce 16-byte IP for IPv6 or 4-byte for IPv4
	b := bi.Bytes()
	if bits == 32 {
		// IPv4 - ensure we have exactly 4 bytes (truncate high-order bytes if necessary)
		buf := make([]byte, 4)
		if len(b) >= 4 {
			copy(buf, b[len(b)-4:])
		} else {
			copy(buf[4-len(b):], b)
		}
		return net.IP(buf)
	}
	// IPv6
	buf := make([]byte, 16)
	if len(b) >= 16 {
		copy(buf, b[len(b)-16:])
	} else {
		copy(buf[16-len(b):], b)
	}
	return net.IP(buf)
}

// nseAvailable checks for common nmap NSE script engine files/dirs
// returning true if the runtime image contains nmap script data.
func nseAvailable() bool {
	paths := []string{
		"/usr/share/nmap/nselib/nse_main.lua",
		"/usr/local/share/nmap/nselib/nse_main.lua",
		"/usr/share/nmap/scripts",
		"/usr/local/share/nmap/scripts",
	}
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			if fi.IsDir() || fi.Mode().IsRegular() {
				return true
			}
		}
	}
	return false
}

// NmapScanner implements the Scanner interface using the vendored nmap package.
type NmapScanner struct{}

// NewNmapScanner returns a new NmapScanner.
func NewNmapScanner() *NmapScanner {
	return &NmapScanner{}
}

// Scan runs a network discovery scan for the given subnet and options.
// It creates a timeout context, validates the subnet CIDR, and processes scan results.
func (s *NmapScanner) Scan(ctx context.Context, subnet string, opts ScanOptions, publisher func(any) error) (*NetworkDiscoveryReport, error) {
	// Validate that subnet is a valid CIDR
	if subnet == "" {
		return nil, fmt.Errorf("subnet is required")
	}
	if _, _, err := net.ParseCIDR(subnet); err != nil {
		return nil, fmt.Errorf("invalid subnet CIDR: %w", err)
	}

	// Apply timeout from options if specified
	timeoutDur := time.Duration(opts.TimeoutSeconds) * time.Second
	if opts.TimeoutSeconds <= 0 {
		timeoutDur = 5 * time.Minute // default to 5 minutes
	}
	ctx, cancel := context.WithTimeout(ctx, timeoutDur)
	defer cancel()

	nmapOpts := []nmap.Option{
		nmap.WithTargets(subnet),
		nmap.WithSkipHostDiscovery(), // treat all hosts as online
	}
	if opts.Ports != "" {
		nmapOpts = append(nmapOpts, nmap.WithPorts(opts.Ports))
	}
	if opts.ServiceDetection {
		nmapOpts = append(nmapOpts, nmap.WithServiceInfo())
	}
	if opts.TLSDetection {
		if nseAvailable() {
			nmapOpts = append(nmapOpts, nmap.WithScripts("ssl-cert", "ssl-enum-ciphers"))
		} else {
			logging.Logger.Warnw("NSE scripts not available; skipping script-based TLS detection. Install nmap script data in the runtime image to enable.")
		}
	}
	if opts.OSDetection {
		nmapOpts = append(nmapOpts, nmap.WithOSDetection())
	}

	// If the provided subnet is a CIDR, run a discovery-first, batched scan.
	if _, ipNet, err := net.ParseCIDR(subnet); err == nil && ipNet != nil {
		// Phase 1: fast host discovery (-sn) to find live hosts
		logging.Logger.Infow("starting host discovery (ping sweep)", "subnet", subnet)
		discScanner, derr := nmap.NewScanner(ctx, nmap.WithTargets(subnet), nmap.WithCustomArguments("-sn", "--host-timeout", "5s"))
		if derr != nil {
			logging.Logger.Errorw("failed to create nmap discovery scanner", "error", derr)
			return nil, fmt.Errorf("host discovery setup failed: %w", derr)
		}
		drun, dwarnings, derr := discScanner.Run()
		if derr != nil {
			logging.Logger.Warnw("host discovery failed, falling back to single-invocation scan", "error", derr, "warnings", dwarnings)
			// fallthrough to single-invocation fallback below
		}

		liveHosts := []string{}
		if drun != nil {
			for _, h := range drun.Hosts {
				if len(h.Addresses) == 0 {
					continue
				}
				// prefer IPv4
				ipAddr := h.Addresses[0].Addr
				for _, a := range h.Addresses {
					if strings.ToLower(a.AddrType) == "ipv4" {
						ipAddr = a.Addr
						break
					}
				}
				liveHosts = append(liveHosts, ipAddr)
			}
		}

		logging.Logger.Infow("host discovery complete", "liveHosts", len(liveHosts))
		if publisher != nil {
			evID := uuid.Must(uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:discovery:%s:%s", subnet, time.Now().UTC().Format(time.RFC3339))), nil)
			_ = publisher(models.ProgressEvent{ID: evID, ScanID: uuid.Nil, Timestamp: time.Now().UTC(), Type: "discovery", Payload: map[string]any{"liveHosts": len(liveHosts)}})
		}

		// If no live hosts found, return an empty report
		if len(liveHosts) == 0 {
			ones, _ := ipNet.Mask.Size()
			report := &NetworkDiscoveryReport{
				ScanID:      uuid.Nil,
				ReportID:    uuid.Nil,
				Network:     ipNet.IP.String(),
				Netmask:     fmt.Sprintf("/%d", ones),
				Ports:       opts.Ports,
				SubmittedAt: time.Now().UTC(),
				Results:     []DiscoveredEndpoint{},
			}
			return report, nil
		}

		// Phase 2: batch live hosts and run port scans per-batch
		batchSize := 32
		if len(liveHosts) < batchSize {
			batchSize = len(liveHosts)
		}
		maxBatchConc := 4
		sem := make(chan struct{}, maxBatchConc)
		var wg sync.WaitGroup
		resultsMu := sync.Mutex{}
		results := make([]DiscoveredEndpoint, 0, len(liveHosts))

		logging.Logger.Infow("starting batched port scans", "liveHosts", len(liveHosts), "batchSize", batchSize, "concurrency", maxBatchConc)

		for i := 0; i < len(liveHosts); i += batchSize {
			j := i + batchSize
			if j > len(liveHosts) {
				j = len(liveHosts)
			}
			batch := liveHosts[i:j]
			wg.Add(1)
			sem <- struct{}{}
			go func(batchTargets []string) {
				defer func() { <-sem; wg.Done() }()
				targets := strings.Join(batchTargets, ",")
				// per-batch options
				batchOpts := []nmap.Option{nmap.WithTargets(targets), nmap.WithSkipHostDiscovery()}
				if opts.Ports != "" {
					batchOpts = append(batchOpts, nmap.WithPorts(opts.Ports))
				}
				if opts.ServiceDetection {
					batchOpts = append(batchOpts, nmap.WithServiceInfo())
				}
				if opts.TLSDetection {
					if nseAvailable() {
						batchOpts = append(batchOpts, nmap.WithScripts("ssl-cert", "ssl-enum-ciphers"))
					} else {
						logging.Logger.Warnw("NSE scripts not available; skipping script-based TLS detection for batch", "targets", targets)
					}
				}

				// per-batch timeout: scale with number of hosts but not exceed overall ctx
				perHostBudget := 20 * time.Second
				batchTimeout := time.Duration(len(batchTargets))*perHostBudget + 30*time.Second
				if dl, ok := ctx.Deadline(); ok {
					remaining := time.Until(dl)
					if remaining < batchTimeout {
						batchTimeout = remaining
					}
				}
				batchCtx, batchCancel := context.WithTimeout(ctx, batchTimeout)
				defer batchCancel()

				scanner, serr := nmap.NewScanner(batchCtx, batchOpts...)
				if serr != nil {
					logging.Logger.Errorw("failed to create nmap scanner for batch", "targets", targets, "error", serr)
					return
				}
				run, warnings, rerr := scanner.Run()
				if rerr != nil {
					logging.Logger.Debugw("nmap batch scan error", "targets", targets, "error", rerr, "warnings", warnings)
					return
				}
				for _, host := range run.Hosts {
					if len(host.Addresses) == 0 {
						continue
					}
					ipAddr := host.Addresses[0].Addr
					for _, a := range host.Addresses {
						if strings.ToLower(a.AddrType) == "ipv4" {
							ipAddr = a.Addr
							break
						}
					}
					endpoint := DiscoveredEndpoint{IP: ipAddr}
					for _, port := range host.Ports {
						pi := PortInfo{Port: int(port.ID), Protocol: port.Protocol, Service: port.Service.Name, ServiceConfidence: port.Service.Confidence}
						if opts.TLSDetection {
							if strings.ToLower(port.Service.Tunnel) == "ssl" {
								pi.IsTLS = true
								pi.TLSVersion = port.Service.Version
							} else {
								for _, sc := range port.Scripts {
									id := strings.ToLower(sc.ID)
									out := strings.ToLower(sc.Output)
									if strings.Contains(id, "ssl") || strings.Contains(id, "tls") || strings.Contains(out, "tls") || strings.Contains(out, "ssl") {
										pi.IsTLS = true
										if port.Service.Version != "" {
											pi.TLSVersion = port.Service.Version
										}
										break
									}
								}
							}
						}
						endpoint.Ports = append(endpoint.Ports, pi)
					}
					// publish per-host progress
					if publisher != nil {
						evID := uuid.Must(uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:%s:%s", ipAddr, time.Now().UTC().Format(time.RFC3339))), nil)
						ev := models.ProgressEvent{ID: evID, ScanID: uuid.Nil, Timestamp: time.Now().UTC(), Type: "host", Payload: map[string]any{"ip": ipAddr, "ports": endpoint.Ports}}
						_ = publisher(ev)
					}
					resultsMu.Lock()
					results = append(results, endpoint)
					resultsMu.Unlock()
				}
			}(batch)
		}
		wg.Wait()

		// Note: skipping separate OS detection pass in batched mode to avoid timeouts and instability.
		ones, _ := ipNet.Mask.Size()
		report := &NetworkDiscoveryReport{
			ScanID:      uuid.Nil,
			ReportID:    uuid.Nil,
			Network:     ipNet.IP.String(),
			Netmask:     fmt.Sprintf("/%d", ones),
			Ports:       opts.Ports,
			SubmittedAt: time.Now().UTC(),
			Results:     results,
		}
		return report, nil
	}

	// Fallback: treat subnet as a single target and run single nmap invocation
	scanner, err := nmap.NewScanner(ctx, nmapOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create nmap scanner: %w", err)
	}

	run, warnings, err := scanner.Run()
	if err != nil {
		return nil, fmt.Errorf("nmap scan failed: %w (warnings: %v)", err, warnings)
	}

	report := &NetworkDiscoveryReport{
		ScanID:      uuid.Nil, // to be set by caller
		ReportID:    uuid.Nil, // to be set by caller
		Network:     subnet,
		Netmask:     "",
		Ports:       opts.Ports,
		SubmittedAt: time.Now().UTC(),
		Results:     []DiscoveredEndpoint{},
	}
	// Try to derive network and netmask from the provided CIDR
	if _, ipNet2, err := net.ParseCIDR(subnet); err == nil && ipNet2 != nil {
		report.Network = ipNet2.IP.String()
		ones, _ := ipNet2.Mask.Size()
		report.Netmask = fmt.Sprintf("/%d", ones)
	}

	for _, host := range run.Hosts {
		if len(host.Addresses) == 0 {
			continue
		}
		// prefer IPv4 address when available
		ipAddr := host.Addresses[0].Addr
		for _, a := range host.Addresses {
			if strings.ToLower(a.AddrType) == "ipv4" {
				ipAddr = a.Addr
				break
			}
		}
		endpoint := DiscoveredEndpoint{
			IP: ipAddr,
		}
		// OS detection
		if opts.OSDetection && len(host.OS.Matches) > 0 {
			// take the top match
			endpoint.OS = &OSInfo{
				Name:       host.OS.Matches[0].Name,
				Confidence: host.OS.Matches[0].Accuracy,
			}
		}
		// Ports
		for _, port := range host.Ports {
			pi := PortInfo{
				Port:              int(port.ID),
				Protocol:          port.Protocol,
				Service:           port.Service.Name,
				ServiceConfidence: port.Service.Confidence,
				IsTLS:             false,
				TLSVersion:        "",
			}
			// TLS detection: prefer explicit tunnel flag, then nmap scripts output
			if opts.TLSDetection {
				if strings.ToLower(port.Service.Tunnel) == "ssl" {
					pi.IsTLS = true
					pi.TLSVersion = port.Service.Version
				} else {
					for _, sc := range port.Scripts {
						id := strings.ToLower(sc.ID)
						out := strings.ToLower(sc.Output)
						if strings.Contains(id, "ssl") || strings.Contains(id, "tls") || strings.Contains(out, "tls") || strings.Contains(out, "ssl") {
							pi.IsTLS = true
							if port.Service.Version != "" {
								pi.TLSVersion = port.Service.Version
							}
							break
						}
					}
				}
			}
			endpoint.Ports = append(endpoint.Ports, pi)
		}
		// publish per-host progress
		if publisher != nil {
			evID := uuid.Must(uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:%s:%s", ipAddr, time.Now().UTC().Format(time.RFC3339))), nil)
			ev := models.ProgressEvent{ID: evID, ScanID: uuid.Nil, Timestamp: time.Now().UTC(), Type: "host", Payload: map[string]any{"ip": ipAddr, "ports": endpoint.Ports}}
			_ = publisher(ev)
		}
		report.Results = append(report.Results, endpoint)
	}
	return report, nil
}
