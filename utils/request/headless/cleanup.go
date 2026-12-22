package headless

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/go-rod/rod/lib/launcher/flags"
	svc1log "github.com/palantir/witchcraft-go-logging/wlog/svclog/svc1log"
	"github.com/shirou/gopsutil/v4/process"
)

// Close releases only browsers launched by this requester. It is safe to call
// repeatedly, including after cancellation. Borrowed browsers remain usable.
// Callers must finish requests before closing the requester.
func (b *Requester) Close(ctx context.Context) {
	if b == nil || !b.ownsBrowser {
		return
	}
	defer func() { b.Browser = nil; b.launcher = nil; b.ownsBrowser = false }()
	defer func() {
		if b.libraryCleanup != nil {
			b.libraryCleanup()
			b.libraryCleanup = nil
		}
	}()
	// The capture context may already have expired. Give shutdown its own budget.
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if b.Browser != nil {
		if err := b.Browser.Context(cleanupCtx).Close(); err != nil {
			svc1log.FromContext(ctx).Debug("Failed to close owned headless browser", svc1log.SafeParam("error", cleanErrMsg(err)))
		}
	}
	if b.launcher != nil {
		// Also reap the process tree when CDP shutdown failed, then remove its profile.
		b.launcher.Kill()
		b.launcher.Cleanup()
	}
}

// Failed launches do not always initialize Rod's exit channel. Use the PID
// instead, so startup failures before cmd.Start never wait on that channel.
type failedBrowserLaunch interface {
	PID() int
	Kill()
	Get(flags.Flag) string
}

func cleanupFailedLaunch(ctx context.Context, launch failedBrowserLaunch) error {
	if pid := launch.PID(); pid > 0 {
		launch.Kill()
		for {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("waiting for failed browser to exit: %w", err)
			}
			exists, err := process.PidExistsWithContext(ctx, int32(pid))
			if err != nil {
				return fmt.Errorf("checking failed browser process: %w", err)
			}
			if !exists {
				break
			}
			if err := waitForCleanupRetry(ctx); err != nil {
				// Preserve the profile if process exit cannot be confirmed.
				return fmt.Errorf("waiting for failed browser to exit: %w", err)
			}
		}
	}
	// Windows can briefly retain profile locks after the browser exits.
	for {
		err := os.RemoveAll(launch.Get(flags.UserDataDir))
		if err == nil {
			return nil
		}
		if waitErr := waitForCleanupRetry(ctx); waitErr != nil {
			return fmt.Errorf("removing failed browser profile: %w", errors.Join(err, waitErr))
		}
	}
}

func waitForCleanupRetry(ctx context.Context) error {
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
