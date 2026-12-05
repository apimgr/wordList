//go:build !windows

package update

func preserveFileSecurity(string, string) error { return nil }
