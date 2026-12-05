//go:build !windows

package audit

func setAuditFileGroup(string, string) error { return nil }
