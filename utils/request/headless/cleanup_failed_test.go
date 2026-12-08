package headless

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/launcher/flags"
)

type failedLaunch struct {
	pid     int
	profile string
	kill    func()
}

func (l failedLaunch) PID() int                { return l.pid }
func (l failedLaunch) Get(_ flags.Flag) string { return l.profile }
func (l failedLaunch) Kill()                   { l.kill() }

func TestFailedLaunchWithoutProcess(t *testing.T) {
	profile := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := cleanupFailedLaunch(ctx, failedLaunch{profile: profile, kill: func() { t.Error("must not kill without a PID") }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatalf("profile was not removed: %v", err)
	}
}

// The helper remains alive until the parent explicitly permits it to exit.
func TestCleanupProcessHelper(t *testing.T) {
	if os.Getenv("WEBSCAN_CLEANUP_PROCESS_HELPER") != "1" {
		return
	}
	var input [1]byte
	_, _ = os.Stdin.Read(input[:])
	os.Exit(0)
}

func TestFailedLaunchWaitsBeforeRemovingProfile(t *testing.T) {
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "-test.run=^TestCleanupProcessHelper$")
	cmd.Env = append(os.Environ(), "WEBSCAN_CLEANUP_PROCESS_HELPER=1")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() { _ = input.Close(); _ = cmd.Process.Kill(); <-exited })
	profile := filepath.Join(t.TempDir(), "profile")
	if err := os.Mkdir(profile, 0700); err != nil {
		t.Fatal(err)
	}
	killed := make(chan struct{})
	launch := failedLaunch{pid: cmd.Process.Pid, profile: profile, kill: func() { close(killed) }}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- cleanupFailedLaunch(ctx, launch) }()
	<-killed
	select {
	case err := <-done:
		t.Fatalf("cleanup returned before process exit: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	if _, err := os.Stat(profile); err != nil {
		t.Fatalf("profile deleted while process alive: %v", err)
	}
	if _, err := input.Write([]byte{'\n'}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatalf("profile remains after exit: %v", err)
	}
}

func TestFailedLaunchTimeoutPreservesProfile(t *testing.T) {
	profile := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	// A no-op kill simulates a process that has not exited before the deadline.
	err := cleanupFailedLaunch(ctx, failedLaunch{pid: os.Getpid(), profile: profile, kill: func() {}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline error, got %v", err)
	}
	if _, err := os.Stat(profile); err != nil {
		t.Fatalf("profile removed without confirming exit: %v", err)
	}
}

func TestFailedLaunchReportsProfileRemovalError(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	err := cleanupFailedLaunch(ctx, failedLaunch{profile: "\x00"})
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "removing failed browser profile") {
		t.Fatalf("expected removal error and deadline, got %v", err)
	}
}
