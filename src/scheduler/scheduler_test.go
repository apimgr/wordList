package scheduler

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apimgr/wordList/src/database"
)

func TestAddRemoveEnableDisableTask(t *testing.T) {
	s := New()
	s.AddTask("t1", time.Hour, func() error { return nil })

	tasks := s.GetTasks()
	if len(tasks) != 1 {
		t.Fatalf("expected 1 task, got %d", len(tasks))
	}
	if !tasks[0].Enabled {
		t.Error("expected task to be enabled by default")
	}

	s.DisableTask("t1")
	tasks = s.GetTasks()
	if tasks[0].Enabled {
		t.Error("expected task to be disabled")
	}

	s.EnableTask("t1")
	tasks = s.GetTasks()
	if !tasks[0].Enabled {
		t.Error("expected task to be re-enabled")
	}

	// no-op on unknown task
	s.EnableTask("unknown")
	s.DisableTask("unknown")

	s.RemoveTask("t1")
	if len(s.GetTasks()) != 0 {
		t.Error("expected task to be removed")
	}
}

func TestNextRunUsesConfiguredLocationAndInterval(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 3, 12, 30, 0, 0, time.UTC)
	got, err := NextRun("0 3 * * *", location, now)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, time.December, 4, 3, 0, 0, 0, location).UTC()
	if !got.Equal(want) {
		t.Fatalf("NextRun cron = %s, want %s", got, want)
	}
	got, err = NextRun("@every 5m", location, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.Add(5 * time.Minute); !got.Equal(want) {
		t.Fatalf("NextRun interval = %s, want %s", got, want)
	}
}

func TestHealthCheckTracksSchedulerHeartbeat(t *testing.T) {
	scheduler := New()
	if scheduler.HealthCheck() {
		t.Fatal("stopped scheduler reported healthy")
	}
	scheduler.AddTask("health", time.Minute, func() error { return nil })
	scheduler.Start()
	if !scheduler.HealthCheck() {
		t.Fatal("running scheduler heartbeat was not healthy")
	}
	scheduler.heartbeat.Store(time.Now().Add(-3 * time.Minute).UnixNano())
	if scheduler.HealthCheck() {
		t.Fatal("stale scheduler heartbeat reported healthy")
	}
	scheduler.heartbeat.Store(time.Now().UnixNano())
	scheduler.Stop()
	if scheduler.HealthCheck() {
		t.Fatal("stopped scheduler remained healthy")
	}
}

func TestRunNow(t *testing.T) {
	s := New()
	var ran int32
	s.AddTask("t1", time.Hour, func() error {
		atomic.AddInt32(&ran, 1)
		return nil
	})

	if err := s.RunNow("t1"); err != nil {
		t.Fatalf("RunNow() error = %v", err)
	}
	if atomic.LoadInt32(&ran) != 1 {
		t.Errorf("task ran %d times, want 1", ran)
	}

	if err := s.RunNow("unknown"); err == nil {
		t.Error("RunNow(unknown) succeeded")
	}

	// error propagates
	wantErr := errors.New("boom")
	s.AddTask("t2", time.Hour, func() error { return wantErr })
	if err := s.RunNow("t2"); !errors.Is(err, wantErr) {
		t.Errorf("RunNow() error = %v, want %v", err, wantErr)
	}
}

func TestRunNowContainsTaskPanic(t *testing.T) {
	s := New()
	s.AddTask("panic", time.Hour, func() error { panic("task failure") })
	if err := s.RunNow("panic"); err == nil {
		t.Fatal("RunNow() did not report the recovered task panic")
	}

	var ran int32
	s.AddTask("healthy", time.Hour, func() error {
		atomic.AddInt32(&ran, 1)
		return nil
	})
	if err := s.RunNow("healthy"); err != nil || atomic.LoadInt32(&ran) != 1 {
		t.Fatalf("healthy task after panic: err=%v runs=%d", err, ran)
	}
}

func TestRunNowProvidesConfiguredTaskTimeout(t *testing.T) {
	s := New()
	if err := s.AddContextScheduledTask("bounded", "@every 1h", time.UTC, func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		if !ok {
			return errors.New("task context has no deadline")
		}
		if time.Until(deadline) > 30*time.Second {
			return errors.New("task context deadline exceeds configured timeout")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTaskTimeout("bounded", 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := s.RunNow("bounded"); err != nil {
		t.Fatalf("RunNow() error = %v", err)
	}
}

func TestRunNowTimeoutInterruptsWithoutCountingFailure(t *testing.T) {
	s := New()
	if err := s.AddContextScheduledTask("timeout", "@every 1h", time.UTC, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTaskTimeout("timeout", 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.tasks["timeout"].LastError = "previous failure"
	s.mu.Unlock()
	err := s.RunNow("timeout")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("RunNow() error = %v, want deadline exceeded", err)
	}
	tasks := s.GetTasks()
	if tasks[0].LastStatus != "interrupted" || tasks[0].FailCount != 0 || tasks[0].RunCount != 0 || tasks[0].LastError != "previous failure" {
		t.Fatalf("timed-out task state = %#v", tasks[0])
	}
}

func TestRunNowDoesNotRunUnrelatedDueTasks(t *testing.T) {
	s := New()
	var unrelatedRuns atomic.Int32
	s.AddTask("unrelated", time.Hour, func() error {
		unrelatedRuns.Add(1)
		return nil
	})
	s.AddTask("requested", time.Hour, func() error { return nil })
	s.mu.Lock()
	s.tasks["unrelated"].NextRun = time.Now().Add(-time.Minute)
	s.mu.Unlock()
	if err := s.RunNow("requested"); err != nil {
		t.Fatalf("RunNow() error = %v", err)
	}
	if got := unrelatedRuns.Load(); got != 0 {
		t.Fatalf("unrelated due task ran %d times", got)
	}
}

func TestFailureHandlerReceivesSanitizedTaskMetadata(t *testing.T) {
	s := New()
	wantErr := errors.New("failure")
	var calls atomic.Int32
	s.SetFailureHandler(func(name string, err error, nextRun time.Time, terminal bool) {
		if name != "failing" || !errors.Is(err, wantErr) || nextRun.IsZero() || !terminal {
			t.Errorf("failure callback arguments = name:%q err:%v next:%s terminal:%t", name, err, nextRun, terminal)
		}
		calls.Add(1)
	})
	s.AddTask("failing", time.Hour, func() error { return wantErr })
	if err := s.RunNow("failing"); !errors.Is(err, wantErr) {
		t.Fatalf("RunNow error = %v, want %v", err, wantErr)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("failure callback called %d times, want once", got)
	}
}

func TestSanitizeTaskErrorRedactsCredentialsAndBoundsLength(t *testing.T) {
	got := sanitizeTaskError(errors.New("https://user:password@example.test password=secret api_key:abc123")) // trufflehog:ignore -- fake credentials test redaction behavior
	if got == nil || strings.Contains(got.Error(), "user:password@") || strings.Contains(got.Error(), "secret") || strings.Contains(got.Error(), "abc123") {
		t.Fatalf("task error was not redacted: %v", got)
	}
	got = sanitizeTaskError(errors.New(strings.Repeat("x", 2000)))
	if got == nil || len(got.Error()) != 1024 {
		t.Fatalf("task error length = %d, want 1024", len(got.Error()))
	}
}

func TestScheduledTaskRetriesWithExponentialBackoff(t *testing.T) {
	s := New()
	var attempts atomic.Int32
	s.AddTask("retry", time.Hour, func() error {
		if attempts.Add(1) == 1 {
			return errors.New("temporary failure")
		}
		return nil
	})
	if err := s.SetTaskRetryPolicy("retry", true, time.Millisecond*20); err != nil {
		t.Fatal(err)
	}
	if err := s.RunNow("retry"); err == nil {
		t.Fatal("first run should fail")
	}
	task := s.GetTasks()[0]
	if task.LastStatus != "retrying" || task.NextRun.Before(time.Now().Add(10*time.Millisecond)) {
		t.Fatalf("failed task retry state = %#v", task)
	}

	s.mu.Lock()
	s.tasks["retry"].NextRun = time.Now().Add(-time.Second)
	s.mu.Unlock()
	s.runDueTasks()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		task = s.GetTasks()[0]
		if task.LastStatus == "success" {
			if attempts.Load() != 2 || task.RunCount != 1 || task.FailCount != 1 {
				t.Fatalf("retry outcome attempts=%d task=%#v", attempts.Load(), task)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("scheduled retry did not complete: %#v", task)
}

func TestContextFailureHandlerOnlyMarksExhaustedFailuresTerminal(t *testing.T) {
	s := New()
	var attempts atomic.Int32
	if err := s.AddContextScheduledTask("retry", "@every 1h", time.UTC, func(context.Context) error {
		attempts.Add(1)
		return errors.New("temporary failure")
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetTaskRetryPolicy("retry", true, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	type failure struct {
		terminal bool
		ctxErr   error
	}
	failures := make(chan failure, maxTaskRetries+1)
	s.SetContextFailureHandler(func(ctx context.Context, _ string, _ error, _ time.Time, terminal bool) {
		failures <- failure{terminal: terminal, ctxErr: ctx.Err()}
	})

	if err := s.RunNow("retry"); err == nil {
		t.Fatal("first run should fail")
	}
	for attempt := 1; attempt <= maxTaskRetries+1; attempt++ {
		if attempt > 1 {
			s.mu.Lock()
			s.tasks["retry"].NextRun = time.Now().Add(-time.Second)
			s.mu.Unlock()
			s.runDueTasks()
		}
		select {
		case got := <-failures:
			wantTerminal := attempt == maxTaskRetries+1
			if got.terminal != wantTerminal || got.ctxErr != nil {
				t.Fatalf("failure callback %d = terminal:%t context error:%v; want terminal:%t and live context", attempt, got.terminal, got.ctxErr, wantTerminal)
			}
		case <-time.After(time.Second):
			t.Fatalf("failure callback %d did not arrive", attempt)
		}
		deadline := time.Now().Add(time.Second)
		for attempt < maxTaskRetries+1 && time.Now().Before(deadline) {
			s.mu.RLock()
			running := s.tasks["retry"].runCancel != nil
			s.mu.RUnlock()
			if !running {
				break
			}
			time.Sleep(time.Millisecond)
		}
	}
	if got := attempts.Load(); got != maxTaskRetries+1 {
		t.Fatalf("task attempts = %d, want %d", got, maxTaskRetries+1)
	}
}

func TestStartStop(t *testing.T) {
	s := New()
	s.Start()
	// starting twice should be a no-op, not panic
	s.Start()
	s.Stop()
	// stopping twice should be a no-op, not panic
	s.Stop()
}

func TestStopWaitsForRunningTasks(t *testing.T) {
	s := New()
	started := make(chan struct{})
	release := make(chan struct{})
	s.AddTask("slow", time.Hour, func() error {
		close(started)
		<-release
		return nil
	})
	s.Start()
	s.mu.Lock()
	s.tasks["slow"].NextRun = time.Now().Add(-time.Second)
	s.mu.Unlock()
	s.runDueTasks()
	<-started

	stopped := make(chan struct{})
	go func() {
		s.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
		t.Fatal("Stop returned before its running task completed")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return after its running task completed")
	}
}

func TestRunDueTasks(t *testing.T) {
	s := New()
	done := make(chan struct{}, 1)
	s.AddTask("due", time.Hour, func() error {
		done <- struct{}{}
		return nil
	})

	// force the task to be immediately due
	s.mu.Lock()
	s.tasks["due"].NextRun = time.Now().Add(-time.Minute)
	s.mu.Unlock()

	s.runDueTasks()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected due task to run")
	}
}

func TestRunDueTasksContainsPanicAndRunsOtherTasks(t *testing.T) {
	s := New()
	completed := make(chan struct{}, 1)
	s.AddTask("panic", time.Hour, func() error { panic("scheduled failure") })
	s.AddTask("healthy", time.Hour, func() error {
		completed <- struct{}{}
		return nil
	})

	s.mu.Lock()
	for _, task := range s.tasks {
		task.NextRun = time.Now().Add(-time.Minute)
	}
	s.mu.Unlock()
	s.runDueTasks()

	select {
	case <-completed:
	case <-time.After(2 * time.Second):
		t.Fatal("healthy scheduled task did not run after another task panicked")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var panicTaskCompleted bool
		for _, task := range s.GetTasks() {
			if task.Name == "panic" && !task.LastRun.IsZero() {
				panicTaskCompleted = true
			}
		}
		if panicTaskCompleted {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("panicking scheduled task did not record completion after recovery")
}

func TestStartupCatchUpRunsInOriginalScheduleOrder(t *testing.T) {
	s := New()
	runs := make(chan string, 2)
	s.AddTask("older", time.Hour, func() error {
		runs <- "older"
		return nil
	})
	s.AddTask("newer", time.Hour, func() error {
		runs <- "newer"
		return nil
	})
	s.mu.Lock()
	s.tasks["older"].NextRun = time.Now().Add(-2 * time.Minute)
	s.tasks["older"].catchUpPending = true
	s.tasks["newer"].NextRun = time.Now().Add(-time.Minute)
	s.tasks["newer"].catchUpPending = true
	s.mu.Unlock()

	s.Start()
	defer s.Stop()
	for _, want := range []string{"older", "newer"} {
		select {
		case got := <-runs:
			if got != want {
				t.Fatalf("catch-up order got %q, want %q", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for catch-up task %q", want)
		}
	}
}

func TestEveryScheduleMinimumInterval(t *testing.T) {
	if _, _, err := scheduleNextFunc("@every 9s", time.UTC); err == nil {
		t.Fatal("@every interval below ten seconds was accepted")
	}
	if _, _, err := scheduleNextFunc("@every 10s", time.UTC); err != nil {
		t.Fatalf("@every 10s was rejected: %v", err)
	}
}

func TestParseInterval(t *testing.T) {
	tests := []struct {
		in   string
		want time.Duration
	}{
		{"minutely", time.Minute},
		{"hourly", time.Hour},
		{"daily", 24 * time.Hour},
		{"weekly", 7 * 24 * time.Hour},
		{"monthly", 30 * 24 * time.Hour},
		{"2h", 2 * time.Hour},
		{"not-a-duration", 24 * time.Hour},
	}

	for _, tt := range tests {
		if got := ParseInterval(tt.in); got != tt.want {
			t.Errorf("ParseInterval(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestPersistentTaskStateAndHistory(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	first := NewWithStore(store)
	first.AddTask("persisted", time.Hour, func() error { return nil })
	if err := first.RunNow("persisted"); err != nil {
		t.Fatal(err)
	}
	first.DisableTask("persisted")

	second := NewWithStore(store)
	second.AddTask("persisted", time.Hour, func() error { return nil })
	tasks := second.GetTasks()
	if len(tasks) != 1 {
		t.Fatalf("restored tasks = %d, want 1", len(tasks))
	}
	if tasks[0].Enabled {
		t.Fatal("disabled state was not restored")
	}
	if tasks[0].LastStatus != "success" || tasks[0].RunCount != 1 || tasks[0].LastRun.IsZero() {
		t.Fatalf("restored task state = %#v", tasks[0])
	}

	var historyCount int
	if err := store.ReadDB().QueryRow(`SELECT count(*) FROM scheduler_history WHERE task_id=? AND status='success'`, "persisted").Scan(&historyCount); err != nil {
		t.Fatal(err)
	}
	if historyCount != 1 {
		t.Fatalf("successful history rows = %d, want 1", historyCount)
	}
}

func TestRetryAttemptStatePersistsAcrossSchedulerRestart(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	first := NewWithStore(store)
	first.AddTask("retry-persisted", time.Hour, func() error { return errors.New("temporary failure") })
	if err := first.SetTaskRetryPolicy("retry-persisted", true, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := first.RunNow("retry-persisted"); err == nil {
		t.Fatal("RunNow() succeeded, want task failure")
	}
	if got := first.GetTasks()[0].retryCount; got != 1 {
		t.Fatalf("first scheduler retry count = %d, want 1", got)
	}

	second := NewWithStore(store)
	second.AddTask("retry-persisted", time.Hour, func() error { return nil })
	if err := second.SetTaskRetryPolicy("retry-persisted", true, time.Minute); err != nil {
		t.Fatal(err)
	}
	restored := second.GetTasks()[0]
	if restored.retryCount != 1 || restored.LastStatus != "retrying" || restored.NextRun.IsZero() {
		t.Fatalf("restored retry state = %#v", restored)
	}
	if err := second.RunNow("retry-persisted"); err != nil {
		t.Fatal(err)
	}
	completed := second.GetTasks()[0]
	if completed.retryCount != 0 || completed.LastStatus != "success" || completed.RunCount != 1 {
		t.Fatalf("completed retry state = %#v", completed)
	}
}

func TestPersistentCatchUpWindow(t *testing.T) {
	store, err := database.OpenSQLite(filepath.Join(t.TempDir(), "server.db"), 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})

	if err := store.SaveSchedulerTask("within-window", time.Hour, true, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSchedulerTask("outside-window", time.Hour, true, time.Now().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	s := NewWithStore(store)
	s.AddTask("within-window", time.Hour, func() error { return nil })
	s.AddTask("outside-window", time.Hour, func() error { return nil })
	for _, task := range s.GetTasks() {
		switch task.Name {
		case "within-window":
			if task.NextRun.After(time.Now()) {
				t.Fatalf("missed task inside catch-up window was not due: %s", task.NextRun)
			}
		case "outside-window":
			if !task.NextRun.After(time.Now()) {
				t.Fatalf("missed task outside catch-up window was not deferred: %s", task.NextRun)
			}
		}
	}
}

func TestScheduledTaskNextOccurrences(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.April, 15, 1, 59, 0, 0, location)
	wantDaily := time.Date(2026, time.April, 15, 2, 0, 0, 0, location)
	dailyNext, _, err := scheduleNextFunc("0 2 * * *", location)
	if err != nil {
		t.Fatal(err)
	}
	if got := dailyNext(now); !got.Equal(wantDaily) {
		t.Fatalf("next daily occurrence = %s, want %s", got, wantDaily)
	}
	wantHourly := time.Date(2026, time.April, 15, 2, 0, 0, 0, location)
	hourlyNext, _, err := scheduleNextFunc("@hourly", location)
	if err != nil {
		t.Fatal(err)
	}
	if got := hourlyNext(now); !got.Equal(wantHourly) {
		t.Fatalf("next hourly occurrence = %s, want %s", got, wantHourly)
	}
}

func TestCronScheduleSupportsListsRangesAndSteps(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.April, 13, 8, 59, 0, 0, location)
	next, _, err := scheduleNextFunc("*/15 9-17 * * 1-5", location)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, time.April, 13, 9, 0, 0, 0, location)
	if got := next(now); !got.Equal(want) {
		t.Fatalf("cron next occurrence = %s, want %s", got, want)
	}
	startStep, _, err := scheduleNextFunc("5/10 * * * *", location)
	if err != nil {
		t.Fatal(err)
	}
	stepNow := time.Date(2026, time.April, 13, 9, 6, 0, 0, location)
	stepWant := time.Date(2026, time.April, 13, 9, 15, 0, 0, location)
	if got := startStep(stepNow); !got.Equal(stepWant) {
		t.Fatalf("cron start-step occurrence = %s, want %s", got, stepWant)
	}
	if _, _, err := scheduleNextFunc("61 * * * *", location); err == nil {
		t.Fatal("out-of-range cron field was accepted")
	}
	if _, _, err := scheduleNextFunc("0 2 * *", location); err == nil {
		t.Fatal("incomplete cron expression was accepted")
	}
}

func TestCronScheduleSupportsSundaySeven(t *testing.T) {
	location := time.UTC
	now := time.Date(2026, time.April, 13, 0, 0, 0, 0, location)
	next, _, err := scheduleNextFunc("0 3 * * 7", location)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, time.April, 19, 3, 0, 0, 0, location)
	if got := next(now); !got.Equal(want) {
		t.Fatalf("cron next occurrence for weekday 7 = %s, want %s", got, want)
	}
}

func TestDailyTaskUsesScheduledTime(t *testing.T) {
	location, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	s := New()
	s.AddDailyTask("daily", 2, 0, location, func() error { return nil })
	task := s.GetTasks()[0]
	local := task.NextRun.In(location)
	if local.Hour() != 2 || local.Minute() != 0 || local.Second() != 0 {
		t.Fatalf("daily task next run = %s, want 02:00 local time", local)
	}
}
