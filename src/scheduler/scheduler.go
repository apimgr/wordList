package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	_ "time/tzdata"

	"github.com/apimgr/wordList/src/database"
)

// Task represents a scheduled task
type Task struct {
	Name              string
	Schedule          string
	Location          *time.Location
	Interval          time.Duration
	Func              func() error
	ContextFunc       func(context.Context) error
	Timeout           time.Duration
	LastRun           time.Time
	NextRun           time.Time
	Enabled           bool
	LastStatus        string
	LastError         string
	RunCount          int64
	FailCount         int64
	NextRunFunc       func(time.Time) time.Time
	Persisted         bool
	RetryOnFail       bool
	RetryDelay        time.Duration
	catchUpPending    bool
	retryCount        int
	isRetry           bool
	scheduledNextRun  time.Time
	runCancel         context.CancelFunc
	previousLastError string
}

const maxTaskRetries = 3
const schedulerPollInterval = time.Second

var taskSecretPattern = regexp.MustCompile(`(?i)(password|passwd|user(?:name)?|login|token|secret|api[_-]?key)(\s*[:=]\s*)[^\s&,;]+`)
var taskURLCredentialPattern = regexp.MustCompile(`(?i)(://)[^/@\s]+@`)
var taskDSNCredentialPattern = regexp.MustCompile(`(?i)[^\s:@]+:[^\s@]+@(tcp|unix)\(`)

// Scheduler manages periodic tasks
type Scheduler struct {
	tasks                 map[string]*Task
	stop                  chan struct{}
	running               bool
	stopping              bool
	mu                    sync.RWMutex
	store                 *database.Store
	catchUpWindow         time.Duration
	loopDone              chan struct{}
	runs                  sync.WaitGroup
	failureHandler        func(name string, err error, nextRun time.Time, terminal bool)
	contextFailureHandler func(context.Context, string, error, time.Time, bool)
	metrics               MetricsObserver
	heartbeat             atomic.Int64
	nodeID                string
}

// HealthCheck reports whether the scheduler loop is running and its heartbeat is fresh.
func (s *Scheduler) HealthCheck() bool {
	s.mu.RLock()
	running := s.running
	shortest := time.Duration(0)
	for _, task := range s.tasks {
		if task.Enabled && task.Interval > 0 && (shortest == 0 || task.Interval < shortest) {
			shortest = task.Interval
		}
	}
	s.mu.RUnlock()
	if !running {
		return false
	}
	if shortest == 0 {
		shortest = schedulerPollInterval
	}
	last := time.Unix(0, s.heartbeat.Load())
	return !last.IsZero() && time.Since(last) <= 2*shortest
}

// MetricsObserver receives bounded scheduler lifecycle measurements.
type MetricsObserver interface {
	RecordSchedulerStart(task string)
	RecordSchedulerEnd(task string, duration time.Duration, err error)
}

// New creates a new scheduler
func New() *Scheduler {
	return &Scheduler{
		tasks:         make(map[string]*Task),
		stop:          make(chan struct{}),
		catchUpWindow: time.Hour,
	}
}

func (s *Scheduler) SetCatchUpWindow(window time.Duration) {
	if window <= 0 {
		return
	}
	s.mu.Lock()
	s.catchUpWindow = window
	s.mu.Unlock()
}

// SetFailureHandler installs the observer used for failed scheduled runs.
func (s *Scheduler) SetFailureHandler(handler func(name string, err error, nextRun time.Time, terminal bool)) {
	s.mu.Lock()
	s.failureHandler = handler
	s.mu.Unlock()
}

func (s *Scheduler) SetContextFailureHandler(handler func(context.Context, string, error, time.Time, bool)) {
	s.mu.Lock()
	s.contextFailureHandler = handler
	s.mu.Unlock()
}

// SetMetricsObserver installs the optional process metrics observer.
func (s *Scheduler) SetMetricsObserver(observer MetricsObserver) {
	s.mu.Lock()
	s.metrics = observer
	s.mu.Unlock()
}

// SetTaskRetryPolicy configures bounded exponential retries for a registered task.
func (s *Scheduler) SetTaskRetryPolicy(name string, enabled bool, delay time.Duration) error {
	if enabled && delay <= 0 {
		return errors.New("retry delay must be positive")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	task, ok := s.tasks[name]
	if !ok {
		return fmt.Errorf("unknown scheduler task %q", name)
	}
	task.RetryOnFail = enabled
	if enabled {
		task.RetryDelay = delay
	}
	return nil
}

// NewWithStore creates a scheduler whose task state and run history are persisted.
func NewWithStore(store *database.Store) *Scheduler {
	scheduler := New()
	scheduler.store = store
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "unknown"
	}
	scheduler.nodeID = fmt.Sprintf("node:%s:%d", hostname, os.Getpid())
	return scheduler
}

func (s *Scheduler) SetTaskTimeout(name string, timeout time.Duration) error {
	if timeout <= 0 {
		return errors.New("task timeout must be positive")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	task, ok := s.tasks[name]
	if !ok {
		return fmt.Errorf("unknown scheduler task %q", name)
	}
	task.Timeout = timeout
	return nil
}

func (s *Scheduler) SetTaskSchedule(name, schedule string, location *time.Location) error {
	if location == nil {
		location = time.UTC
	}
	nextFunc, interval, err := scheduleNextFunc(schedule, location)
	if err != nil {
		return err
	}
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	nextRun := nextFunc(time.Now())
	if nextRun.IsZero() {
		return fmt.Errorf("scheduler expression %q has no occurrence in the next five years", schedule)
	}
	s.mu.Lock()
	task, ok := s.tasks[name]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("unknown scheduler task %q", name)
	}
	if task.Schedule == schedule && task.Location != nil && task.Location.String() == location.String() {
		s.mu.Unlock()
		return nil
	}
	task.Schedule = schedule
	task.Location = location
	task.Interval = interval
	task.NextRunFunc = nextFunc
	task.NextRun = nextRun
	task.scheduledNextRun = nextRun
	task.catchUpPending = false
	enabled := task.Enabled
	s.mu.Unlock()
	if s.store != nil {
		return s.store.SaveSchedulerTaskSchedule(name, schedule, enabled, nextRun)
	}
	return nil
}

// AddTask adds a fixed-interval task to the scheduler.
func (s *Scheduler) AddTask(name string, interval time.Duration, fn func() error) {
	if interval <= 0 {
		interval = time.Minute
	}
	if err := s.AddScheduledTask(name, "@every "+interval.String(), time.UTC, fn); err != nil {
		log.Printf("scheduler task registration failed task=%q error=%q", name, err)
	}
}

func (s *Scheduler) AddDailyTask(name string, hour, minute int, location *time.Location, fn func() error) {
	if err := s.AddScheduledTask(name, fmt.Sprintf("%d %d * * *", minute, hour), location, fn); err != nil {
		log.Printf("scheduler task registration failed task=%q error=%q", name, err)
	}
}

func (s *Scheduler) AddHourlyTask(name string, fn func() error) {
	if err := s.AddScheduledTask(name, "@hourly", time.UTC, fn); err != nil {
		log.Printf("scheduler task registration failed task=%q error=%q", name, err)
	}
}

func (s *Scheduler) AddScheduledTask(name, schedule string, location *time.Location, fn func() error) error {
	return s.addScheduledTask(name, schedule, location, fn, nil)
}

func (s *Scheduler) AddContextScheduledTask(name, schedule string, location *time.Location, fn func(context.Context) error) error {
	return s.addScheduledTask(name, schedule, location, nil, fn)
}

func (s *Scheduler) addScheduledTask(name, schedule string, location *time.Location, fn func() error, contextFn func(context.Context) error) error {
	if location == nil {
		location = time.UTC
	}
	nextFunc, interval, err := scheduleNextFunc(schedule, location)
	if err != nil {
		return err
	}
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	initialNext := nextFunc(time.Now())
	if initialNext.IsZero() {
		return fmt.Errorf("scheduler expression %q has no occurrence in the next five years", schedule)
	}
	s.mu.Lock()
	task := &Task{
		Name: name, Schedule: schedule, Location: location, Interval: interval, Func: fn, ContextFunc: contextFn, Timeout: time.Hour,
		NextRunFunc: nextFunc, NextRun: initialNext, Enabled: true,
	}
	if s.store != nil {
		if state, err := s.store.LoadSchedulerTask(name); err == nil && state.Found {
			now := time.Now().UTC()
			task.Persisted = true
			task.LastRun = state.LastRun
			task.LastStatus = state.LastStatus
			task.LastError = state.LastError
			task.RunCount = state.RunCount
			task.FailCount = state.FailCount
			task.retryCount = state.RetryCount
			task.Enabled = state.Enabled
			if state.LastStatus == "running" {
				staleCLIHolder := ""
				if strings.HasPrefix(state.LockedBy, "cli:") {
					if pid, parseErr := strconv.Atoi(strings.TrimPrefix(state.LockedBy, "cli:")); parseErr == nil && !processAlive(pid) {
						staleCLIHolder = state.LockedBy
					}
				}
				recovered, recoverErr := s.store.RecoverSchedulerTask(name, s.nodeID, staleCLIHolder, now, taskLease(task.Timeout))
				if recoverErr != nil {
					log.Printf("scheduler task recovery failed task=%q error=%q", name, recoverErr)
				}
				if recovered {
					task.LastStatus = "interrupted"
					task.catchUpPending = true
				} else {
					task.LastStatus = ""
					if state.NextRun.After(now) {
						task.NextRun = state.NextRun
					} else {
						task.NextRun = nextFunc(now)
					}
				}
			}
			staleCLIHolder := ""
			if strings.HasPrefix(state.LockedBy, "cli:") {
				if pid, parseErr := strconv.Atoi(strings.TrimPrefix(state.LockedBy, "cli:")); parseErr == nil && !processAlive(pid) {
					staleCLIHolder = state.LockedBy
				}
			}
			if normalized, normalizeErr := s.store.NormalizeSchedulerTaskStatus(name, s.nodeID, staleCLIHolder, now, taskLease(task.Timeout)); normalizeErr != nil {
				log.Printf("scheduler task status normalization failed task=%q error=%q", name, normalizeErr)
			} else if normalized {
				task.LastStatus = "interrupted"
				task.catchUpPending = true
			}
			if task.LastStatus == "interrupted" {
				task.NextRun = now
			} else if state.Schedule != schedule || state.NextRun.IsZero() || (state.NextRun.Before(now) && now.Sub(state.NextRun) > s.catchUpWindow) {
				task.NextRun = nextFunc(now)
			} else {
				task.NextRun = state.NextRun
				task.catchUpPending = task.Enabled && state.NextRun.Before(now)
			}
		}
	}
	s.tasks[name] = task
	s.mu.Unlock()
	if s.store != nil {
		if err := s.store.SaveSchedulerTaskSchedule(name, schedule, task.Enabled, task.NextRun); err != nil {
			log.Printf("scheduler task state save failed task=%q error=%q", name, err)
		}
	}
	return nil
}

// RemoveTask removes a task from the scheduler
func (s *Scheduler) RemoveTask(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tasks, name)
	log.Printf("Scheduler: Removed task '%s'", name)
}

// EnableTask enables a task
func (s *Scheduler) EnableTask(name string) {
	s.mu.Lock()
	var nextRun time.Time
	var schedule string
	if task, ok := s.tasks[name]; ok {
		task.Enabled = true
		task.catchUpPending = false
		task.NextRun = time.Now().Add(task.Interval)
		if task.NextRunFunc != nil {
			task.NextRun = task.NextRunFunc(time.Now())
		}
		nextRun = task.NextRun
		schedule = task.Schedule
	}
	s.mu.Unlock()
	if s.store != nil && !nextRun.IsZero() {
		if err := s.store.SaveSchedulerTaskSchedule(name, schedule, true, nextRun); err != nil {
			log.Printf("scheduler task enable state failed task=%q error=%q", name, err)
		}
	}
}

// DisableTask disables a task
func (s *Scheduler) DisableTask(name string) {
	s.mu.Lock()
	var schedule string
	var nextRun time.Time
	if task, ok := s.tasks[name]; ok {
		task.Enabled = false
		schedule = task.Schedule
		nextRun = task.NextRun
	}
	s.mu.Unlock()
	if s.store != nil && schedule != "" {
		if err := s.store.SaveSchedulerTaskSchedule(name, schedule, false, nextRun); err != nil {
			log.Printf("scheduler task disable state failed task=%q error=%q", name, err)
		}
	}
}

// Start begins the scheduler loop
func (s *Scheduler) Start() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.stopping = false
	s.heartbeat.Store(time.Now().UnixNano())
	s.stop = make(chan struct{})
	s.loopDone = make(chan struct{})
	taskNames := make([]string, 0, len(s.tasks))
	for name := range s.tasks {
		taskNames = append(taskNames, name)
	}
	sort.Strings(taskNames)
	taskList := strings.Join(taskNames, ", ")
	catchUpTasks := make([]*Task, 0)
	for _, task := range s.tasks {
		if task.catchUpPending && task.Enabled {
			catchUpTasks = append(catchUpTasks, task)
		}
	}
	sort.Slice(catchUpTasks, func(i, j int) bool {
		if catchUpTasks[i].NextRun.Equal(catchUpTasks[j].NextRun) {
			return catchUpTasks[i].Name < catchUpTasks[j].Name
		}
		return catchUpTasks[i].NextRun.Before(catchUpTasks[j].NextRun)
	})
	if len(catchUpTasks) > 0 {
		s.runs.Add(1)
	}
	s.mu.Unlock()

	log.Printf("scheduler.started tasks=%q", taskList)
	s.runDueTasks()
	if len(catchUpTasks) > 0 {
		go func() {
			defer s.runs.Done()
			for _, task := range catchUpTasks {
				select {
				case <-s.stop:
					return
				default:
				}
				s.mu.Lock()
				if !task.catchUpPending || !task.Enabled || s.stopping {
					s.mu.Unlock()
					continue
				}
				task.catchUpPending = false
				task.LastStatus = "queued"
				s.mu.Unlock()
				if err := s.runTask(task.Name, ""); err != nil {
					log.Printf("scheduler.catch_up_failed task=%q error=%q", task.Name, err)
				}
			}
		}()
	}

	go func() {
		defer close(s.loopDone)
		ticker := time.NewTicker(schedulerPollInterval)
		defer ticker.Stop()

		for {
			select {
			case <-s.stop:
				return
			case <-ticker.C:
				s.heartbeat.Store(time.Now().UnixNano())
				s.runDueTasks()
			}
		}
	}()
}

// Stop stops the scheduler
func (s *Scheduler) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}

	close(s.stop)
	s.running = false
	s.stopping = true
	loopDone := s.loopDone
	s.mu.Unlock()
	<-loopDone

	runsDone := make(chan struct{})
	go func() {
		s.runs.Wait()
		close(runsDone)
	}()
	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	select {
	case <-runsDone:
	case <-timer.C:
		s.interruptRunningTasks(time.Now().UTC())
	}
}

func (s *Scheduler) interruptRunningTasks(at time.Time) {
	s.mu.Lock()
	var interrupted []string
	for _, task := range s.tasks {
		if task.runCancel != nil {
			task.runCancel()
		}
		if task.LastStatus == "running" {
			task.LastStatus = "interrupted"
			interrupted = append(interrupted, task.Name)
		}
	}
	s.mu.Unlock()
	if s.store == nil {
		return
	}
	for _, name := range interrupted {
		if err := s.store.InterruptSchedulerTask(name, s.nodeID, at); err != nil {
			log.Printf("scheduler task interruption state failed task=%q error=%q", name, err)
		}
	}
}

// runDueTasks executes tasks that are due
func (s *Scheduler) runDueTasks() {
	s.mu.Lock()
	now := time.Now()
	dueTasks := make([]*Task, 0)

	for _, task := range s.tasks {
		if task.Enabled && !task.catchUpPending && task.LastStatus != "queued" && task.LastStatus != "running" && now.After(task.NextRun) {
			retrying := task.RetryOnFail && task.retryCount > 0 && task.LastStatus == "retrying"
			if !retrying {
				task.NextRun = now.Add(task.Interval)
				if task.NextRunFunc != nil {
					task.NextRun = task.NextRunFunc(now)
				}
				task.scheduledNextRun = task.NextRun
			}
			task.previousLastError = task.LastError
			task.LastStatus = "running"
			task.isRetry = retrying
			s.runs.Add(1)
			dueTasks = append(dueTasks, task)
		}
	}
	s.mu.Unlock()

	for _, task := range dueTasks {
		go func(t *Task) {
			defer s.runs.Done()
			started := time.Now().UTC()
			holder := s.nodeID
			if s.store != nil {
				acquired, lockErr := s.store.AcquireSchedulerTaskLock(t.Name, holder, started, taskLease(t.Timeout))
				if lockErr != nil || !acquired {
					s.mu.Lock()
					t.LastStatus = "pending"
					t.NextRun = time.Now().Add(time.Minute)
					s.mu.Unlock()
					if lockErr != nil {
						log.Printf("scheduler task lock failed task=%q error=%q", t.Name, lockErr)
					}
					return
				}
			}
			if s.metrics != nil {
				s.metrics.RecordSchedulerStart(t.Name)
			}
			if s.store != nil {
				if err := s.store.StartSchedulerTask(t.Name, holder, started); err != nil {
					log.Printf("scheduler task start state failed task=%q error=%q", t.Name, err)
					_ = s.store.ReleaseSchedulerTaskLock(t.Name, holder)
					s.mu.Lock()
					t.LastStatus = "pending"
					s.mu.Unlock()
					return
				}
			}
			taskContext, cancelTask := context.WithTimeout(context.Background(), t.Timeout)
			defer cancelTask()
			s.mu.Lock()
			t.runCancel = cancelTask
			s.mu.Unlock()
			err := runTaskFunc(t, taskContext)
			safeErr := sanitizeTaskError(err)
			interrupted := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
			finished := time.Now().UTC()
			if s.metrics != nil {
				s.metrics.RecordSchedulerEnd(t.Name, finished.Sub(started), err)
			}
			if err != nil && !interrupted {
				log.Printf("scheduler.task_failed level=WARN task=%q error=%q", t.Name, safeErr)
			} else if !interrupted {
				log.Printf("scheduler.task_succeeded level=DEBUG task=%q", t.Name)
			}

			s.mu.Lock()
			t.LastRun = finished
			t.LastStatus = "success"
			t.LastError = ""
			if interrupted {
				t.LastStatus = "interrupted"
				t.LastError = t.previousLastError
			} else if err != nil {
				t.LastStatus = "failed"
				t.LastError = safeErr.Error()
				t.FailCount++
				if t.RetryOnFail && t.retryCount < maxTaskRetries {
					delay := t.RetryDelay * time.Duration(1<<t.retryCount)
					t.retryCount++
					t.NextRun = finished.Add(delay)
					t.LastStatus = "retrying"
					log.Printf("scheduler.task_retry_scheduled level=WARN task=%q attempt=%d delay=%s", t.Name, t.retryCount, delay)
				} else if t.RetryOnFail {
					t.NextRun = t.scheduledNextRun
					log.Printf("scheduler.task_retries_exhausted level=ERROR task=%q attempts=%d error=%q", t.Name, t.retryCount, t.LastError)
				}
			} else {
				t.RunCount++
				t.retryCount = 0
				if t.isRetry {
					t.NextRun = t.scheduledNextRun
				}
				t.isRetry = false
			}
			t.previousLastError = ""
			nextRun := t.NextRun
			runCount, failCount := t.RunCount, t.FailCount
			lastStatus, retryCount := t.LastStatus, t.retryCount
			failureHandler := s.failureHandler
			contextFailureHandler := s.contextFailureHandler
			s.mu.Unlock()
			if s.store != nil {
				finishErr := safeErr
				if interrupted {
					finishErr = nil
				}
				if persistErr := s.store.FinishSchedulerTask(t.Name, holder, started, finished, finishErr, lastStatus, retryCount, nextRun, runCount, failCount); persistErr != nil {
					log.Printf("scheduler task finish state failed task=%q error=%q", t.Name, persistErr)
				}
			}
			if err != nil && !interrupted {
				if contextFailureHandler != nil {
					contextFailureHandler(taskContext, t.Name, safeErr, nextRun, lastStatus != "retrying")
				} else if failureHandler != nil {
					failureHandler(t.Name, safeErr, nextRun, lastStatus != "retrying")
				}
			}
			s.mu.Lock()
			t.runCancel = nil
			s.mu.Unlock()
		}(task)
	}
}

// RunNow immediately runs a task by name
func (s *Scheduler) RunNow(name string) error {
	return s.runTask(name, "maintenance")
}

func (s *Scheduler) runTask(name, source string) error {
	s.mu.RLock()
	task, ok := s.tasks[name]
	s.mu.RUnlock()

	if !ok {
		return fmt.Errorf("unknown scheduler task %q", name)
	}

	if source == "maintenance" {
		log.Printf("scheduler.task_started level=INFO task=%q source=%s", name, source)
	}
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return errors.New("scheduler is stopping")
	}
	if !task.Enabled {
		s.mu.Unlock()
		return errors.New("task is disabled")
	}
	if task.LastStatus == "running" {
		s.mu.Unlock()
		return errors.New("task is already running")
	}
	holder := fmt.Sprintf("cli:%d", os.Getpid())
	task.catchUpPending = false
	task.previousLastError = task.LastError
	task.LastStatus = "running"
	task.isRetry = task.retryCount > 0
	s.runs.Add(1)
	s.mu.Unlock()
	defer s.runs.Done()
	started := time.Now().UTC()
	if s.store != nil {
		acquired, lockErr := s.store.AcquireSchedulerTaskLock(name, holder, started, taskLease(task.Timeout))
		if lockErr != nil {
			s.mu.Lock()
			task.LastStatus = "pending"
			s.mu.Unlock()
			return lockErr
		}
		if !acquired {
			s.mu.Lock()
			task.LastStatus = "pending"
			s.mu.Unlock()
			return errors.New("task is already running on this server")
		}
	}
	taskContext, cancelTask := context.WithTimeout(context.Background(), task.Timeout)
	s.mu.Lock()
	task.runCancel = cancelTask
	s.mu.Unlock()
	defer cancelTask()
	if s.metrics != nil {
		s.metrics.RecordSchedulerStart(name)
	}
	if s.store != nil {
		if err := s.store.StartSchedulerTask(name, holder, started); err != nil {
			log.Printf("scheduler task start state failed task=%q error=%q", name, err)
			_ = s.store.ReleaseSchedulerTaskLock(name, holder)
			s.mu.Lock()
			task.LastStatus = "pending"
			s.mu.Unlock()
			return err
		}
	}
	err := runTaskFunc(task, taskContext)
	safeErr := sanitizeTaskError(err)
	finished := time.Now().UTC()
	if s.metrics != nil {
		s.metrics.RecordSchedulerEnd(name, finished.Sub(started), err)
	}

	s.mu.Lock()
	task.LastRun = finished
	task.NextRun = task.NextRunFunc(task.LastRun)
	task.scheduledNextRun = task.NextRun
	task.LastStatus = "success"
	task.LastError = ""
	interrupted := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
	if interrupted {
		task.LastStatus = "interrupted"
	} else if err != nil {
		task.LastStatus = "failed"
		task.LastError = safeErr.Error()
		task.FailCount++
		if task.RetryOnFail && task.retryCount < maxTaskRetries {
			delay := task.RetryDelay * time.Duration(1<<task.retryCount)
			task.retryCount++
			task.NextRun = finished.Add(delay)
			task.LastStatus = "retrying"
			log.Printf("scheduler.task_retry_scheduled level=WARN task=%q attempt=%d delay=%s", task.Name, task.retryCount, delay)
		} else if task.RetryOnFail {
			task.NextRun = task.scheduledNextRun
			log.Printf("scheduler.task_retries_exhausted level=ERROR task=%q attempts=%d error=%q", task.Name, task.retryCount, task.LastError)
		}
	} else {
		task.RunCount++
		task.retryCount = 0
		if task.isRetry {
			task.NextRun = task.scheduledNextRun
		}
	}
	if interrupted {
		task.LastError = task.previousLastError
	}
	task.previousLastError = ""
	task.isRetry = false
	nextRun := task.NextRun
	runCount, failCount := task.RunCount, task.FailCount
	lastStatus, retryCount := task.LastStatus, task.retryCount
	failureHandler := s.failureHandler
	contextFailureHandler := s.contextFailureHandler
	s.mu.Unlock()
	if s.store != nil {
		finishErr := safeErr
		if interrupted {
			finishErr = nil
		}
		if persistErr := s.store.FinishSchedulerTask(name, holder, started, finished, finishErr, lastStatus, retryCount, nextRun, runCount, failCount); persistErr != nil {
			log.Printf("scheduler task finish state failed task=%q error=%q", name, persistErr)
		}
	}
	if err != nil && !interrupted {
		if contextFailureHandler != nil {
			contextFailureHandler(taskContext, task.Name, safeErr, nextRun, lastStatus != "retrying")
		} else if failureHandler != nil {
			failureHandler(task.Name, safeErr, nextRun, lastStatus != "retrying")
		}
	}
	s.mu.Lock()
	task.runCancel = nil
	s.mu.Unlock()

	return safeErr
}

func sanitizeTaskError(err error) error {
	if err == nil {
		return nil
	}
	message := taskURLCredentialPattern.ReplaceAllString(err.Error(), "$1[redacted]@")
	message = taskDSNCredentialPattern.ReplaceAllString(message, "[redacted]@$1(")
	message = taskSecretPattern.ReplaceAllString(message, "$1$2[redacted]")
	if len(message) > 1024 {
		message = message[:1024]
	}
	return sanitizedTaskError{message: message, cause: err}
}

func taskLease(timeout time.Duration) time.Duration {
	lease := 2 * timeout
	if lease < 10*time.Minute {
		return 10 * time.Minute
	}
	return lease
}

type sanitizedTaskError struct {
	message string
	cause   error
}

func (err sanitizedTaskError) Error() string { return err.message }

func (err sanitizedTaskError) Unwrap() error { return err.cause }

func runTaskFunc(task *Task, ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("task panicked")
		}
	}()
	if task.ContextFunc != nil {
		err = task.ContextFunc(ctx)
	} else {
		err = task.Func()
	}
	if err == nil {
		return ctx.Err()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// GetTasks returns all registered tasks
func (s *Scheduler) GetTasks() []Task {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tasks := make([]Task, 0, len(s.tasks))
	for _, t := range s.tasks {
		tasks = append(tasks, *t)
	}
	return tasks
}

// ParseInterval parses interval strings like "hourly", "daily", "weekly"
func ParseInterval(s string) time.Duration {
	switch s {
	case "minutely":
		return time.Minute
	case "hourly":
		return time.Hour
	case "daily":
		return 24 * time.Hour
	case "weekly":
		return 7 * 24 * time.Hour
	case "monthly":
		return 30 * 24 * time.Hour
	default:
		// Try to parse as duration
		if d, err := time.ParseDuration(s); err == nil {
			return d
		}
		return 24 * time.Hour // Default to daily
	}
}
