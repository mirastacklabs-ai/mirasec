package networkdiscovery

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestRunCmdAndParse_ParsesHost(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX sh script and Unix paths")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("needs a POSIX sh (not on Windows runners)")
	}
	// write a small nmap-like XML fixture
	content := `<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.0.2.5" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
      </port>
    </ports>
  </host>
</nmaprun>`
	tmp, err := os.CreateTemp("", "nmap-*.xml")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	fname := tmp.Name()
	defer func() { _ = os.Remove(fname) }()
	if _, err := tmp.Write([]byte(content)); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	_ = tmp.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	seen := 0
	// run `sh -c cat <file>` so RunCmdAndParse can execute a command that
	// prints the fixture to stdout (simulating nmap -oX -)
	cmd := "sh"
	args := []string{"-c", fmt.Sprintf("cat %s", fname)}
	err = RunCmdAndParse(ctx, cmd, args, func(h nmapHostXML) error {
		if len(h.Addresses) != 1 {
			t.Fatalf("expected 1 address, got %d", len(h.Addresses))
		}
		if h.Addresses[0].Addr != "192.0.2.5" {
			t.Fatalf("unexpected address: %s", h.Addresses[0].Addr)
		}
		seen++
		return nil
	})
	if err != nil {
		t.Fatalf("RunCmdAndParse error: %v", err)
	}
	if seen != 1 {
		t.Fatalf("expected to see 1 host, saw %d", seen)
	}
}
