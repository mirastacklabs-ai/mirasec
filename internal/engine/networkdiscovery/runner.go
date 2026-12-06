package networkdiscovery

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"syscall"
)

// Minimal structs to decode host elements from nmap XML output.
type nmapHostXML struct {
	Addresses []struct {
		Addr     string `xml:"addr,attr"`
		AddrType string `xml:"addrtype,attr"`
	} `xml:"address"`
	// Ports and OS can be extended as needed by callers.
}

// RunCmdAndParse runs an external command (usually `nmap -oX - ...`) and
// streams its stdout as XML, invoking onHost for each parsed <host> element.
func RunCmdAndParse(ctx context.Context, command string, args []string, onHost func(nmapHostXML) error) error {
	cmd := exec.Command(command, args...)
	// On Unix create a process group so we can signal the whole group.
	if runtime.GOOS != "windows" {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe failed: %w", err)
	}
	cmd.Stderr = nil

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start command: %w", err)
	}

	// Ensure process is killed if context is cancelled.
	doneCh := make(chan error, 1)
	go func() {
		select {
		case <-ctx.Done():
			if cmd.Process != nil {
				// Kill process group on Unix, single process on Windows.
				if runtime.GOOS != "windows" {
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				} else {
					_ = cmd.Process.Kill()
				}
			}
		case <-doneCh:
		}
	}()

	dec := xml.NewDecoder(stdout)
	for {
		// If context cancelled, stop parsing and return.
		select {
		case <-ctx.Done():
			// ensure process killed
			if cmd.Process != nil {
				if runtime.GOOS != "windows" {
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				} else {
					_ = cmd.Process.Kill()
				}
			}
			return ctx.Err()
		default:
		}

		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			return fmt.Errorf("xml token read error: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "host" {
			var h nmapHostXML
			if err := dec.DecodeElement(&h, &se); err != nil {
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				return fmt.Errorf("failed to decode host element: %w", err)
			}
			if onHost != nil {
				if err := onHost(h); err != nil {
					// caller signalled to stop
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
					return err
				}
			}
		}
	}

	// signal goroutine we're done and wait for process
	close(doneCh)
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("command finished with error: %w", err)
	}
	return nil
}
