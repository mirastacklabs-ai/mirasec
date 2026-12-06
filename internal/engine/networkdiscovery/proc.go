package networkdiscovery

import (
	"errors"
	"fmt"
	"os/exec"
)

// ErrNmapNotFound is returned when the nmap binary is not on PATH.
var ErrNmapNotFound = errors.New("nmap not found on PATH; install nmap or use the Docker image ghcr.io/mirastacklabs-ai/mirasec")

// nmapBinary locates nmap (nmap.exe on Windows) via PATH.
func nmapBinary() (string, error) {
	p, err := exec.LookPath("nmap")
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNmapNotFound, err)
	}
	return p, nil
}
