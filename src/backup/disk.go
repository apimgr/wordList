package backup

import "fmt"

// VolumeStats returns total and available bytes for the filesystem containing path.
func VolumeStats(path string) (int64, int64, error) {
	return volumeStats(path)
}

// FilesystemID returns a stable identifier shared by paths on the same volume.
func FilesystemID(path string) (string, error) {
	identity, err := filesystemID(path)
	if err != nil {
		return "", fmt.Errorf("identify filesystem for %s: %w", path, err)
	}
	return identity, nil
}
