//go:build windows

package svcmgr

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestWindowsUserServiceLifecycleCommands(t *testing.T) {
	tests := []struct {
		name string
		run  func() error
		want []string
	}{
		{
			name: "start",
			run:  startUserService,
			want: []string{"schtasks.exe /Change /TN " + appName + " /ENABLE", "schtasks.exe /Run /TN " + appName},
		},
		{
			name: "stop",
			run:  stopUserService,
			want: []string{"schtasks.exe /End /TN " + appName},
		},
		{
			name: "restart",
			run:  restartUserService,
			want: []string{"schtasks.exe /End /TN " + appName, "schtasks.exe /Change /TN " + appName + " /ENABLE", "schtasks.exe /Run /TN " + appName},
		},
		{
			name: "disable",
			run:  disableUserService,
			want: []string{"schtasks.exe /End /TN " + appName, "schtasks.exe /Change /TN " + appName + " /DISABLE"},
		},
		{
			name: "uninstall",
			run:  uninstallUserService,
			want: []string{"schtasks.exe /Query /TN " + appName, "sc.exe query " + appName, "schtasks.exe /End /TN " + appName, "schtasks.exe /Delete /TN " + appName + " /F"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			previousRunner := runUserTaskCommand
			var got []string
			runUserTaskCommand = func(name string, args ...string) error {
				got = append(got, strings.Join(append([]string{name}, args...), " "))
				if name == "sc.exe" {
					return errors.New("system service is not installed")
				}
				return nil
			}
			t.Cleanup(func() {
				runUserTaskCommand = previousRunner
			})

			if err := test.run(); err != nil {
				t.Fatalf("%s user task: %v", test.name, err)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("commands = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestWindowsUserServiceDetectionDistinguishesSystemService(t *testing.T) {
	for _, test := range []struct {
		name        string
		taskErr     error
		systemErr   error
		wantUserSvc bool
	}{
		{name: "user task only", systemErr: errors.New("not installed"), wantUserSvc: true},
		{name: "system service", wantUserSvc: false},
		{name: "no task", taskErr: errors.New("not installed"), systemErr: errors.New("not installed"), wantUserSvc: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			previousRunner := runUserTaskCommand
			runUserTaskCommand = func(name string, args ...string) error {
				if name == "schtasks.exe" {
					return test.taskErr
				}
				return test.systemErr
			}
			defer func() {
				runUserTaskCommand = previousRunner
			}()
			if got := userServiceInstalled(); got != test.wantUserSvc {
				t.Fatalf("userServiceInstalled() = %t, want %t", got, test.wantUserSvc)
			}
		})
	}
}
