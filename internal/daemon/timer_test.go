package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRefreshTimerUsesBootTime(t *testing.T) {
	timer := newRefreshTimer(slog.New(slog.DiscardHandler))
	defer timer.close()
	if timer.f == nil {
		t.Fatal("boottime timerfd was not created")
	}
	raw, err := timer.f.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var fdinfo string
	var readErr error
	if err := raw.Control(func(fd uintptr) {
		b, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", fd))
		fdinfo, readErr = string(b), err
	}); err != nil {
		t.Fatal(err)
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	want := fmt.Sprintf("clockid: %d", unix.CLOCK_BOOTTIME)
	got := strings.Join(strings.Fields(fdinfo), " ")
	if !strings.Contains(got, want) {
		t.Fatalf("fdinfo = %q, want %q", fdinfo, want)
	}
}

func TestRefreshTimerWaitsWakesAndDisarms(t *testing.T) {
	timer := newRefreshTimer(slog.New(slog.DiscardHandler))
	defer timer.close()
	wake := make(chan struct{}, 1)

	start := time.Now()
	if !timer.wait(t.Context(), wake, 25*time.Millisecond, true) {
		t.Fatal("wait returned false before context cancel")
	}
	if elapsed := time.Since(start); elapsed < 15*time.Millisecond {
		t.Fatalf("timer fired too early: %v", elapsed)
	}

	// Interrupting an armed wait returns promptly and disarms any leftover
	// expiration so the next wait observes its full delay.
	done := make(chan bool, 1)
	go func() {
		done <- timer.wait(t.Context(), wake, 10*time.Second, true)
	}()
	wake <- struct{}{}
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("wake returned false")
		}
	case <-time.After(time.Second):
		t.Fatal("wake did not interrupt armed timer")
	}

	// A leftover unread expiration is cleared when the timer is re-armed.
	if err := timer.set(time.Nanosecond); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	if !timer.wait(t.Context(), wake, 30*time.Millisecond, true) {
		t.Fatal("wait after re-arm returned false")
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond {
		t.Fatalf("wait after re-arm fired early: %v", elapsed)
	}

	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		done <- timer.wait(ctx, wake, 10*time.Second, true)
	}()
	cancel()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("cancelled wait returned true")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not interrupt armed timer")
	}
}
