package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"

	"github.com/apimgr/wordList/src/common/i18n"
	"github.com/apimgr/wordList/src/common/urlutil"
	"github.com/apimgr/wordList/src/config"
	"github.com/apimgr/wordList/src/paths"
)

const brandingImageTTL = 24 * time.Hour

var brandingImageCacheMu sync.Mutex

func brandingImageHandler(cfg *config.ServerConfig, kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, i18n.Translate(i18n.LanguageFromRequest(r), "error.method_not_allowed"), http.StatusMethodNotAllowed)
			return
		}
		if cfg == nil {
			http.NotFound(w, r)
			return
		}
		var source string
		switch kind {
		case "logo":
			source = cfg.Server.Branding.Logo
		case "favicon":
			source = cfg.Server.Branding.Favicon
		case "og-image":
			source = cfg.Server.SEO.OGImage
		default:
			http.NotFound(w, r)
			return
		}
		size := r.URL.Query().Get("size")
		data, contentType, err := resolveBrandingImage(r.Context(), source, kind, size)
		if err != nil {
			switch kind {
			case "favicon":
				data, err = staticFS.ReadFile("static/icons/favicon-32.png")
				contentType = "image/png"
				if err == nil {
					if width, height, mode := brandingImageSize(kind, size); width > 0 {
						data, err = scaleBrandingImage(data, width, height, mode)
					}
				}
			case "og-image":
				data, err = staticFS.ReadFile("static/icons/icon-512.png")
				contentType = "image/png"
				if err == nil {
					if width, height, mode := brandingImageSize(kind, size); width > 0 {
						data, err = scaleBrandingImage(data, width, height, mode)
					}
				}
			default:
				data, err = staticFS.ReadFile("static/icon.svg")
				contentType = "image/svg+xml"
			}
		}
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if contentType == "image/svg+xml" {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
		}
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	}
}

func resolveBrandingImage(ctx context.Context, source, kind, size string) ([]byte, string, error) {
	if strings.TrimSpace(source) == "" {
		return nil, "", fmt.Errorf("branding image is not configured")
	}
	data, contentType, cacheKey, err := loadBrandingImage(ctx, source)
	if err != nil {
		return nil, "", err
	}
	if !validBrandingImageBytes(data, contentType) {
		return nil, "", fmt.Errorf("branding image data does not match its type")
	}
	warmBrandingImageSizes(data, contentType, cacheKey, kind)
	width, height, mode := brandingImageSize(kind, size)
	if width == 0 {
		return data, contentType, nil
	}
	if contentType == "image/svg+xml" {
		return data, contentType, nil
	}
	scaledKey := fmt.Sprintf("%s-%dx%d-%s.png", cacheKey, width, height, mode)
	if cached, ok := readBrandingCache(scaledKey); ok {
		return cached, "image/png", nil
	}
	scaled, err := scaleBrandingImage(data, width, height, mode)
	if err != nil {
		return data, contentType, nil
	}
	writeBrandingCache(scaledKey, scaled)
	return scaled, "image/png", nil
}

func warmBrandingImageSizes(data []byte, contentType, cacheKey, kind string) {
	if contentType == "image/svg+xml" {
		return
	}
	var requested []string
	switch kind {
	case "logo":
		requested = []string{"50", "200"}
	case "favicon":
		requested = []string{"16", "32", "48", "180", "192", "512"}
	case "og-image":
		requested = []string{"1200x630"}
	}
	for _, size := range requested {
		width, height, mode := brandingImageSize(kind, size)
		key := fmt.Sprintf("%s-%dx%d-%s.png", cacheKey, width, height, mode)
		if _, ok := readBrandingCache(key); ok {
			continue
		}
		if scaled, err := scaleBrandingImage(data, width, height, mode); err == nil {
			writeBrandingCache(key, scaled)
		}
	}
}

func brandingImageSize(kind, requested string) (int, int, string) {
	switch kind {
	case "logo":
		switch requested {
		case "50":
			return 50, 0, "fit"
		case "200":
			return 200, 0, "fit"
		}
	case "favicon":
		for _, width := range []int{16, 32, 48, 180, 192, 512} {
			if requested == fmt.Sprint(width) {
				return width, width, "contain"
			}
		}
	case "og-image":
		if requested == "1200x630" || requested == "" {
			return 1200, 630, "cover"
		}
	}
	return 0, 0, ""
}

func loadBrandingImage(ctx context.Context, source string) ([]byte, string, string, error) {
	if strings.HasPrefix(strings.ToLower(source), "https://") {
		key := sha256.Sum256([]byte(source))
		cacheKey := hex.EncodeToString(key[:])
		if data, ok := readFreshBrandingCache(cacheKey); ok {
			contentType := brandingImageType(data)
			if contentType == "" {
				return nil, "", "", fmt.Errorf("cached image type is invalid")
			}
			contentHash := sha256.Sum256(data)
			return data, contentType, cacheKey + "-" + hex.EncodeToString(contentHash[:]), nil
		}
		data, contentType, err := urlutil.FetchRemoteImage(ctx, source, urlutil.DefaultFetchRemoteImageConfig())
		if err != nil {
			return nil, "", "", err
		}
		if !validBrandingImageBytes(data, contentType) {
			return nil, "", "", fmt.Errorf("remote image data does not match its declared type")
		}
		writeBrandingCache(cacheKey, data)
		contentHash := sha256.Sum256(data)
		return data, contentType, cacheKey + "-" + hex.EncodeToString(contentHash[:]), nil
	}
	if strings.HasPrefix(strings.ToLower(source), "data:") {
		data, contentType, err := decodeBrandingDataURI(source)
		key := sha256.Sum256([]byte(source))
		return data, contentType, "data-" + hex.EncodeToString(key[:]), err
	}
	if filepath.Base(source) != source || strings.ContainsAny(source, `/\\`) {
		return nil, "", "", fmt.Errorf("invalid branding asset name")
	}
	directory := filepath.Join(paths.ConfigDir(), "assets")
	dirInfo, err := os.Lstat(directory)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
		return nil, "", "", fmt.Errorf("branding assets directory is unavailable")
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return nil, "", "", err
	}
	assetPath := filepath.Join(directory, source)
	info, err := os.Lstat(assetPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2*1024*1024 {
		return nil, "", "", fmt.Errorf("branding asset is unavailable")
	}
	if err := os.Chmod(assetPath, 0600); err != nil {
		return nil, "", "", err
	}
	data, err := os.ReadFile(assetPath)
	if err != nil {
		return nil, "", "", err
	}
	contentType := brandingAssetContentType(data, source)
	keyInput := fmt.Sprintf("%s:%d:%d", source, info.Size(), info.ModTime().UnixNano())
	key := sha256.Sum256([]byte(keyInput))
	return data, contentType, hex.EncodeToString(key[:]), nil
}

func decodeBrandingDataURI(value string) ([]byte, string, error) {
	parts := strings.SplitN(value, ",", 2)
	if len(parts) != 2 {
		return nil, "", fmt.Errorf("invalid branding data URI")
	}
	header := strings.TrimPrefix(parts[0], "data:")
	base64Encoded := strings.HasSuffix(strings.ToLower(header), ";base64")
	mediaHeader := header
	if base64Encoded {
		mediaHeader = header[:len(header)-len(";base64")]
	}
	mediaType, _, err := mime.ParseMediaType(mediaHeader)
	if err != nil {
		return nil, "", fmt.Errorf("invalid branding data media type")
	}
	mediaType = strings.ToLower(mediaType)
	if mediaType != "image/png" && mediaType != "image/jpeg" && mediaType != "image/webp" && mediaType != "image/x-icon" && mediaType != "image/svg+xml" {
		return nil, "", fmt.Errorf("unsupported branding data type")
	}
	var data []byte
	if base64Encoded {
		data, err = base64.StdEncoding.DecodeString(parts[1])
	} else {
		var decoded string
		decoded, err = url.PathUnescape(parts[1])
		data = []byte(decoded)
	}
	if err != nil || len(data) > 256*1024 {
		return nil, "", fmt.Errorf("invalid or oversized branding data URI")
	}
	if !validBrandingImageBytes(data, mediaType) {
		return nil, "", fmt.Errorf("branding data does not match its image type")
	}
	return data, mediaType, nil
}

func brandingImageType(data []byte) string {
	for _, contentType := range []string{"image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon"} {
		if urlutilImageSignature(data, contentType) {
			return contentType
		}
	}
	return ""
}

func urlutilImageSignature(data []byte, contentType string) bool {
	switch contentType {
	case "image/png":
		return len(data) >= 8 && string(data[:8]) == "\x89PNG\r\n\x1a\n"
	case "image/jpeg":
		return len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff
	case "image/gif":
		return len(data) >= 6 && (string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a")
	case "image/webp":
		return len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
	case "image/x-icon":
		return len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0
	default:
		return false
	}
}

func brandingAssetContentType(data []byte, name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".svg":
		return "image/svg+xml"
	case ".ico":
		return "image/x-icon"
	}
	return http.DetectContentType(data)
}

func scaleBrandingImage(data []byte, width, height int, mode string) ([]byte, error) {
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if config.Width < 1 || config.Height < 1 || config.Width > 8192 || config.Height > 8192 {
		return nil, fmt.Errorf("branding image dimensions are invalid")
	}
	source, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	bounds := source.Bounds()
	if bounds.Dx() < 1 || bounds.Dy() < 1 || bounds.Dx() > 8192 || bounds.Dy() > 8192 {
		return nil, fmt.Errorf("branding image dimensions are invalid")
	}
	if height == 0 {
		height = max(1, int(float64(bounds.Dy())*float64(width)/float64(bounds.Dx())))
	}
	if width > 8192 || height > 8192 {
		return nil, fmt.Errorf("scaled branding image dimensions are invalid")
	}
	canvas := image.NewRGBA(image.Rect(0, 0, width, height))
	if mode == "cover" {
		sourceAspect, targetAspect := float64(bounds.Dx())/float64(bounds.Dy()), float64(width)/float64(height)
		crop := bounds
		if sourceAspect > targetAspect {
			cropWidth := int(float64(bounds.Dy()) * targetAspect)
			crop.Min.X += (bounds.Dx() - cropWidth) / 2
			crop.Max.X = crop.Min.X + cropWidth
		} else if sourceAspect < targetAspect {
			cropHeight := int(float64(bounds.Dx()) / targetAspect)
			crop.Min.Y += (bounds.Dy() - cropHeight) / 2
			crop.Max.Y = crop.Min.Y + cropHeight
		}
		draw.CatmullRom.Scale(canvas, canvas.Bounds(), source, crop, draw.Over, nil)
	} else {
		scale := min(float64(width)/float64(bounds.Dx()), float64(height)/float64(bounds.Dy()))
		scaledWidth, scaledHeight := max(1, int(float64(bounds.Dx())*scale)), max(1, int(float64(bounds.Dy())*scale))
		tmp := image.NewRGBA(image.Rect(0, 0, scaledWidth, scaledHeight))
		draw.CatmullRom.Scale(tmp, tmp.Bounds(), source, bounds, draw.Over, nil)
		if mode == "fit" {
			canvas = image.NewRGBA(image.Rect(0, 0, scaledWidth, scaledHeight))
		}
		x, y := (canvas.Bounds().Dx()-scaledWidth)/2, (canvas.Bounds().Dy()-scaledHeight)/2
		draw.Draw(canvas, image.Rect(x, y, x+scaledWidth, y+scaledHeight), tmp, tmp.Bounds().Min, draw.Src)
	}
	var output bytes.Buffer
	if err := png.Encode(&output, canvas); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func validBrandingImageBytes(data []byte, contentType string) bool {
	switch contentType {
	case "image/svg+xml":
		decoder := xml.NewDecoder(bytes.NewReader(data))
		for {
			token, err := decoder.Token()
			if err != nil {
				return false
			}
			if start, ok := token.(xml.StartElement); ok {
				return start.Name.Local == "svg"
			}
		}
	case "image/x-icon":
		if len(data) < 6 || data[0] != 0 || data[1] != 0 || data[2] != 1 || data[3] != 0 {
			return false
		}
		count := int(data[4]) | int(data[5])<<8
		if count == 0 || count > 64 || len(data) < 6+16*count {
			return false
		}
		for index := 0; index < count; index++ {
			entry := data[6+16*index : 6+16*(index+1)]
			width, height := int(entry[0]), int(entry[1])
			if width == 0 {
				width = 256
			}
			if height == 0 {
				height = 256
			}
			size := int(entry[8]) | int(entry[9])<<8 | int(entry[10])<<16 | int(entry[11])<<24
			offset := int(entry[12]) | int(entry[13])<<8 | int(entry[14])<<16 | int(entry[15])<<24
			if width > 8192 || height > 8192 || size <= 0 || offset < 6+16*count || offset > len(data) || size > len(data)-offset {
				return false
			}
		}
		return true
	case "image/png", "image/jpeg", "image/gif", "image/webp":
		decoded, format, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return false
		}
		return decoded.Width > 0 && decoded.Height > 0 && decoded.Width <= 8192 && decoded.Height <= 8192 && map[string]string{"png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp"}[format] == contentType
	default:
		return false
	}
}

func readFreshBrandingCache(key string) ([]byte, bool) {
	brandingImageCacheMu.Lock()
	defer brandingImageCacheMu.Unlock()
	if !secureBrandingCacheDir() {
		return nil, false
	}
	file := brandingCachePath(key)
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	age := time.Since(info.ModTime())
	if age < 0 || age >= brandingImageTTL {
		return nil, false
	}
	if info.Mode().Perm() != 0600 && os.Chmod(file, 0600) != nil {
		return nil, false
	}
	data, err := os.ReadFile(file)
	return data, err == nil
}

func readBrandingCache(key string) ([]byte, bool) {
	brandingImageCacheMu.Lock()
	defer brandingImageCacheMu.Unlock()
	if !secureBrandingCacheDir() {
		return nil, false
	}
	file := brandingCachePath(key)
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	if info.Mode().Perm() != 0600 && os.Chmod(file, 0600) != nil {
		return nil, false
	}
	data, err := os.ReadFile(file)
	return data, err == nil
}

func writeBrandingCache(key string, data []byte) {
	brandingImageCacheMu.Lock()
	defer brandingImageCacheMu.Unlock()
	if !secureBrandingCacheDir() {
		return
	}
	directory := filepath.Join(paths.CacheDir(), "branding-images")
	temporary, err := os.CreateTemp(directory, ".branding-*.tmp")
	if err != nil {
		return
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return
	}
	if err := temporary.Close(); err != nil {
		return
	}
	_ = os.Rename(name, brandingCachePath(key))
}

func brandingCachePath(key string) string {
	return filepath.Join(paths.CacheDir(), "branding-images", key+".cache")
}

func secureBrandingCacheDir() bool {
	cacheRoot := paths.CacheDir()
	if err := os.MkdirAll(cacheRoot, 0700); err != nil {
		return false
	}
	rootInfo, err := os.Lstat(cacheRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if err := os.Chmod(cacheRoot, 0700); err != nil {
		return false
	}
	directory := filepath.Join(cacheRoot, "branding-images")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return false
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	return os.Chmod(directory, 0700) == nil
}
