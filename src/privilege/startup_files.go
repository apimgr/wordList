package privilege

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ParseListenPorts validates and normalizes the server's single or dual port setting.
func ParseListenPorts(value string) ([]string, error) { return parsePorts(value) }

func startupConfigFiles(configDir string) []string {
	files := []string{filepath.Join(configDir, "server.yml")}
	areaDir := filepath.Join(configDir, "server.d")
	areaInfo, err := os.Lstat(areaDir)
	if err != nil || !areaInfo.IsDir() || areaInfo.Mode()&os.ModeSymlink != 0 {
		return files
	}
	resolvedAreaDir, err := filepath.EvalSymlinks(areaDir)
	if err != nil {
		return files
	}
	entries, err := os.ReadDir(areaDir)
	if err != nil {
		return files
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		path := filepath.Join(areaDir, name)
		info, err := os.Lstat(path)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			path, err = filepath.EvalSymlinks(path)
			if err != nil {
				continue
			}
			relative, relErr := filepath.Rel(resolvedAreaDir, path)
			if relErr != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
				continue
			}
			info, err = os.Stat(path)
			if err != nil {
				continue
			}
		}
		if info.Mode().IsRegular() {
			files = append(files, path)
		}
	}
	return files
}
