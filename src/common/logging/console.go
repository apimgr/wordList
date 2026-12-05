package logging

import "sync"

// ConsoleMu serializes log lines with complete console messages such as the startup banner.
var ConsoleMu sync.Mutex
