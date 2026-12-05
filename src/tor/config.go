package tor

import "time"

// Config contains the application-owned Tor settings.
type Config struct {
	Binary                    string
	Expose                    bool
	ContactEmail              string
	UseNetwork                bool
	MaxCircuits               int
	StartupTimeout            time.Duration
	CircuitTimeout            time.Duration
	BootstrapTimeout          time.Duration
	SafeLogging               bool
	MaxStreamsPerCircuit      int
	CloseCircuitOnStreamLimit bool
	BandwidthRate             string
	BandwidthBurst            string
	MaxMonthlyBandwidth       string
	NumIntroPoints            int
	VirtualPort               int
}

// Paths identifies the application-owned persistent directories.
type Paths struct {
	Config string
	Data   string
	Log    string
}

func (c Config) normalized() Config {
	if c.MaxCircuits == 0 {
		c.MaxCircuits = 32
	}
	if c.StartupTimeout == 0 {
		c.StartupTimeout = 60 * time.Second
	}
	if c.CircuitTimeout == 0 {
		c.CircuitTimeout = 60 * time.Second
	}
	if c.BootstrapTimeout == 0 {
		c.BootstrapTimeout = 180 * time.Second
	}
	if c.MaxStreamsPerCircuit == 0 {
		c.MaxStreamsPerCircuit = 100
	}
	if c.NumIntroPoints == 0 {
		c.NumIntroPoints = 3
	}
	if c.VirtualPort == 0 {
		c.VirtualPort = 80
	}
	if c.BandwidthRate == "" {
		c.BandwidthRate = "1 MB"
	}
	if c.BandwidthBurst == "" {
		c.BandwidthBurst = "2 MB"
	}
	if c.MaxMonthlyBandwidth == "" {
		c.MaxMonthlyBandwidth = "100 GB"
	}
	return c
}
