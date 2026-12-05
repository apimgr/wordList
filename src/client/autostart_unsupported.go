//go:build !linux && !darwin && !windows

package main

func autoStartEnabled() bool  { return false }
func setAutoStart(bool) error { return nil }
