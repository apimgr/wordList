package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/logrotation"
	"github.com/apimgr/wordList/src/remotelog"
)

type accessLogSink struct {
	mu        sync.Mutex
	directory string
	filename  string
	rotation  logrotation.Config
	sizeLimit int64
	file      *os.File
	console   io.Writer
	remote    *remotelog.Manager
	closed    bool
}

func (sink *accessLogSink) SetRemoteLogManager(manager *remotelog.Manager) {
	if sink == nil {
		return
	}
	sink.mu.Lock()
	sink.remote = manager
	sink.mu.Unlock()
}

func openAccessLogSink(directory string, cfg *config.ServerConfig, console io.Writer) (*accessLogSink, error) {
	settings := accessLogRotationConfig(cfg)
	settings.Directory = directory
	policy, err := logrotation.ParsePolicy(settings.Rotate)
	if err != nil {
		return nil, err
	}
	sink := &accessLogSink{directory: directory, filename: settings.Filename, rotation: settings, sizeLimit: policy.SizeLimit(), console: console}
	if sink.console == nil {
		sink.console = io.Discard
	}
	if err := sink.openActive(); err != nil {
		return nil, err
	}
	return sink, nil
}

func accessLogRotationConfig(cfg *config.ServerConfig) logrotation.Config {
	settings := logrotation.Config{Filename: "access.log", Rotate: "monthly", Keep: "none"}
	if cfg == nil {
		return settings
	}
	cfg.ReadLock()
	access := cfg.Server.Logs.Access
	cfg.ReadUnlock()
	if access.Filename != "" {
		settings.Filename = access.Filename
	}
	if access.Rotate != "" {
		settings.Rotate = access.Rotate
	}
	if access.Keep != "" {
		settings.Keep = access.Keep
	}
	settings.Compress = access.Compress
	return settings
}

func (sink *accessLogSink) Write(value []byte) (int, error) {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.closed || sink.file == nil {
		return 0, os.ErrClosed
	}
	written, err := sink.file.Write(value)
	if err != nil || written != len(value) {
		return written, err
	}
	_, consoleErr := sink.console.Write(value)
	if sink.remote != nil {
		sink.remote.Publish("access", "info", time.Now().UTC(), string(value))
	}
	if sink.sizeLimit > 0 {
		if info, statErr := sink.file.Stat(); statErr != nil {
			return written, errors.Join(consoleErr, fmt.Errorf("inspect access log size: %w", statErr))
		} else if info.Size() >= sink.sizeLimit {
			consoleErr = errors.Join(consoleErr, sink.rotateLocked(time.Now().UTC()))
		}
	}
	return written, consoleErr
}

func (sink *accessLogSink) Rotate(cfg *config.ServerConfig, now time.Time) error {
	return sink.RotateContext(context.Background(), cfg, now)
}

func (sink *accessLogSink) RotateContext(ctx context.Context, cfg *config.ServerConfig, now time.Time) error {
	if ctx == nil {
		return errors.New("access log rotation context is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	settings := accessLogRotationConfig(cfg)
	settings.Directory = sink.directory
	policy, err := logrotation.ParsePolicy(settings.Rotate)
	if err != nil {
		return err
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.closed {
		return os.ErrClosed
	}
	previousFilename := sink.filename
	sink.filename = settings.Filename
	sink.rotation = settings
	sink.sizeLimit = policy.SizeLimit()
	var rotateErr error
	if previousFilename != sink.filename {
		rotateErr = sink.closeActive()
		previousPath := filepath.Join(sink.directory, previousFilename)
		if info, err := os.Lstat(previousPath); err == nil && !info.Mode().IsRegular() {
			rotateErr = errors.Join(rotateErr, errors.New("previous access log is not a regular file"))
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			rotateErr = errors.Join(rotateErr, fmt.Errorf("inspect previous access log: %w", err))
		}
	} else {
		_, rotateErr = logrotation.RotateContext(ctx, sink.rotation, now)
	}
	if sink.file == nil {
		rotateErr = errors.Join(rotateErr, sink.openActive())
	}
	return rotateErr
}

func (sink *accessLogSink) Reopen() error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.closed {
		return os.ErrClosed
	}
	closeErr := sink.closeActive()
	openErr := sink.openActive()
	return errors.Join(closeErr, openErr)
}

func (sink *accessLogSink) Close() error {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	sink.closed = true
	return sink.closeActive()
}

func (sink *accessLogSink) rotateLocked(now time.Time) error {
	closeErr := sink.closeActive()
	var rotateErr error
	if closeErr == nil {
		_, rotateErr = logrotation.Rotate(sink.rotation, now)
	}
	openErr := sink.openActive()
	return errors.Join(closeErr, rotateErr, openErr)
}

func (sink *accessLogSink) openActive() error {
	directoryInfo, err := os.Lstat(sink.directory)
	if err != nil {
		return fmt.Errorf("inspect access log directory: %w", err)
	}
	if !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("access log directory must be a non-symlink directory")
	}
	path := filepath.Join(sink.directory, sink.filename)
	before, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect access log: %w", err)
	}
	if err == nil && !before.Mode().IsRegular() {
		return errors.New("access log must be a regular non-symlink file")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open access log: %w", err)
	}
	after, statErr := os.Lstat(path)
	opened, fileStatErr := file.Stat()
	if statErr != nil || fileStatErr != nil || after.Mode()&os.ModeSymlink != 0 || !opened.Mode().IsRegular() || !os.SameFile(after, opened) || before != nil && !os.SameFile(before, opened) {
		_ = file.Close()
		return errors.New("access log changed during validation")
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return fmt.Errorf("protect access log: %w", err)
	}
	sink.file = file
	return nil
}

func (sink *accessLogSink) closeActive() error {
	if sink.file == nil {
		return nil
	}
	file := sink.file
	sink.file = nil
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(syncErr, closeErr); err != nil {
		return fmt.Errorf("close access log: %w", err)
	}
	return nil
}
