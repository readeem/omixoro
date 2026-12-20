package daemon

import (
	"context"
	"log/slog"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// refreshTimer waits for a delay using CLOCK_BOOTTIME so deadlines include
// time spent suspended. It falls back to time.NewTimer if timerfd cannot be
// used.
type refreshTimer struct {
	log *slog.Logger
	f   *os.File
}

func newRefreshTimer(log *slog.Logger) *refreshTimer {
	fd, err := unix.TimerfdCreate(unix.CLOCK_BOOTTIME, unix.TFD_CLOEXEC|unix.TFD_NONBLOCK)
	if err != nil {
		log.Warn("boottime timer unavailable; falling back to monotonic timer", "err", err)
		return &refreshTimer{log: log}
	}
	return &refreshTimer{log: log, f: os.NewFile(uintptr(fd), "refresh-timer")}
}

func (t *refreshTimer) close() {
	if t.f != nil {
		t.f.Close()
		t.f = nil
	}
}

func (t *refreshTimer) set(d time.Duration) error {
	raw, err := t.f.SyscallConn()
	if err != nil {
		return err
	}
	var spec unix.ItimerSpec
	if d > 0 {
		spec.Value = unix.NsecToTimespec(int64(d))
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.TimerfdSettime(int(fd), 0, &spec, nil)
	}); err != nil {
		return err
	}
	return serr
}

func (t *refreshTimer) wait(ctx context.Context, wake <-chan struct{}, delay time.Duration, armed bool) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case <-wake:
		return true
	default:
	}
	if !armed {
		select {
		case <-ctx.Done():
			return false
		case <-wake:
			return ctx.Err() == nil
		}
	}
	delay = max(delay, time.Nanosecond)
	if t.f == nil {
		return waitMonotonic(ctx, wake, delay)
	}
	if err := t.f.SetReadDeadline(time.Time{}); err != nil {
		return t.fallbackWait(ctx, wake, delay, err)
	}
	if err := t.set(delay); err != nil {
		return t.fallbackWait(ctx, wake, delay, err)
	}
	done := make(chan error, 1)
	go func() {
		var buf [8]byte
		_, err := t.f.Read(buf[:])
		done <- err
	}()
	select {
	case <-ctx.Done():
		_ = t.f.SetReadDeadline(time.Unix(1, 0))
		<-done
		_ = t.set(0)
		return false
	case <-wake:
		_ = t.f.SetReadDeadline(time.Unix(1, 0))
		<-done
		_ = t.set(0)
		return ctx.Err() == nil
	case err := <-done:
		if err != nil {
			return t.fallbackWait(ctx, wake, delay, err)
		}
		return ctx.Err() == nil
	}
}

func (t *refreshTimer) fallbackWait(ctx context.Context, wake <-chan struct{}, delay time.Duration, err error) bool {
	t.log.Warn("boottime timer failed; falling back to monotonic timer", "err", err)
	t.close()
	return waitMonotonic(ctx, wake, delay)
}

func waitMonotonic(ctx context.Context, wake <-chan struct{}, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-wake:
		return ctx.Err() == nil
	case <-timer.C:
		return ctx.Err() == nil
	}
}
