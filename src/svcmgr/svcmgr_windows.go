//go:build windows

package svcmgr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/svc"
)

func runWindowsService(run func(context.Context) error) (bool, error) {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false, err
	}
	if err := svc.Run(appName, windowsService{run: run}); err != nil {
		return true, err
	}
	return true, nil
}

type windowsService struct {
	run func(context.Context) error
}

func (service windowsService) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	status := svc.Status{State: svc.StartPending}
	statuses <- status
	finish := func(err error) (bool, uint32) {
		statuses <- svc.Status{State: svc.Stopped}
		if err != nil {
			return false, 1
		}
		return false, 0
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runDone := make(chan error, 1)
	go func() { runDone <- service.run(ctx) }()

	status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	statuses <- status
	for {
		select {
		case err := <-runDone:
			return finish(err)
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- status
			case svc.Stop, svc.Shutdown:
				status = svc.Status{State: svc.StopPending}
				statuses <- status
				cancel()
				return finish(<-runDone)
			}
		}
	}
}

var runUserTaskCommand = func(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

func InstallUser() error {
	if userServiceInstalled() {
		return errors.New("a user logon task is already installed")
	}
	binaryPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve current executable for user task: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(binaryPath); err == nil {
		binaryPath = resolved
	}
	if _, err := exec.LookPath("schtasks.exe"); err != nil {
		return fmt.Errorf("schtasks.exe is unavailable: %w", err)
	}
	command := `"` + strings.ReplaceAll(binaryPath, `"`, `\"`) + `"`
	if err := runUserTaskCommand("schtasks.exe", "/Create", "/SC", "ONLOGON", "/TN", appName, "/TR", command, "/RL", "LIMITED"); err != nil {
		return fmt.Errorf("create user logon task: %w", err)
	}
	if err := runUserTaskCommand("schtasks.exe", "/Run", "/TN", appName); err != nil {
		return fmt.Errorf("start user logon task: %w", err)
	}
	return nil
}

func userServiceInstalled() bool {
	if runUserTaskCommand("schtasks.exe", "/Query", "/TN", appName) != nil {
		return false
	}
	return runUserTaskCommand("sc.exe", "query", appName) != nil
}

// IsUserServiceInstalled reports whether the current account has its own logon task.
func IsUserServiceInstalled() bool { return userServiceInstalled() }

func startUserService() error {
	if err := runUserTaskCommand("schtasks.exe", "/Change", "/TN", appName, "/ENABLE"); err != nil {
		return fmt.Errorf("enable user logon task: %w", err)
	}
	return runUserTaskCommand("schtasks.exe", "/Run", "/TN", appName)
}

func stopUserService() error {
	return runUserTaskCommand("schtasks.exe", "/End", "/TN", appName)
}

func restartUserService() error {
	if err := stopUserService(); err != nil {
		return fmt.Errorf("stop user logon task: %w", err)
	}
	return startUserService()
}

func disableUserService() error {
	if err := stopUserService(); err != nil {
		return fmt.Errorf("stop user logon task: %w", err)
	}
	return runUserTaskCommand("schtasks.exe", "/Change", "/TN", appName, "/DISABLE")
}

func uninstallUserService() error {
	if userServiceInstalled() {
		_ = stopUserService()
	}
	if err := runUserTaskCommand("schtasks.exe", "/Delete", "/TN", appName, "/F"); err != nil {
		return fmt.Errorf("remove user logon task: %w", err)
	}
	return nil
}
