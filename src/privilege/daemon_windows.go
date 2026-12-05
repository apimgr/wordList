//go:build windows

package privilege

// Daemonize is intentionally a no-op on Windows, where server services are managed by SCM.
func Daemonize([]string) error { return nil }
