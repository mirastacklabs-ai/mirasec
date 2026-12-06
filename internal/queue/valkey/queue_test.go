package valkey

import (
	"errors"
	"testing"
)

func TestIsNoGroup(t *testing.T) {
	if !isNoGroup(errors.New("NOGROUP No such key 'scan.jobs' or consumer group 'scan-workers' in XREADGROUP with GROUP option")) {
		t.Fatal("expected isNoGroup to detect NOGROUP error")
	}
	if isNoGroup(errors.New("some other error")) {
		t.Fatal("unexpected true for unrelated error")
	}
}

func TestIsBusyGroup(t *testing.T) {
	if !isBusyGroup(errors.New("BUSYGROUP Consumer Group name already exists")) {
		t.Fatal("expected isBusyGroup to detect BUSYGROUP error")
	}
	if isBusyGroup(errors.New("another error")) {
		t.Fatal("unexpected true for unrelated error")
	}
}
