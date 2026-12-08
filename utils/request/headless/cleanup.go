package headless

import (
	"context"
	"time"

	svc1log "github.com/palantir/witchcraft-go-logging/wlog/svclog/svc1log"
)

// Close releases only browsers launched by this requester. It is safe to call
// repeatedly, including after cancellation. Borrowed browsers remain usable.
// Callers must finish requests before closing the requester.
func (b *Requester) Close(ctx context.Context) {
	if b == nil || !b.ownsBrowser {
		return
	}
	defer func() { b.Browser = nil; b.launcher = nil; b.ownsBrowser = false }()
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
