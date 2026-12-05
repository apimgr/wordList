package mode

func productionPolicy() runtimePolicy {
	return runtimePolicy{
		cacheHeaders: map[string]string{"Cache-Control": "public, max-age=31536000, immutable"},
		logLevel:     "info",
		cacheAssets:  true,
	}
}
