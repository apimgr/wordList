package mode

func developmentPolicy() runtimePolicy {
	return runtimePolicy{
		cacheHeaders: map[string]string{
			"Cache-Control": "no-cache, no-store, must-revalidate",
			"Pragma":        "no-cache",
			"Expires":       "0",
		},
		logLevel:   "debug",
		autoReload: true,
		profiling:  true,
	}
}
