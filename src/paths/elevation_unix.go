//go:build !windows

package paths

import "os"

func initialElevation() bool { return os.Geteuid() == 0 }
