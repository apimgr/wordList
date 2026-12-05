package server

import (
	"crypto/sha1"
	"net/http"
	"net/mail"
	"strings"

	"github.com/apimgr/wordList/src/config"
	"github.com/go-chi/chi/v5"
)

const zbase32Alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"

func webKeyDirectoryHandler(cfg *config.ServerConfig, policy bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		files := activePGPFiles()
		if files == nil {
			http.NotFound(w, r)
			return
		}
		publicKey, err := files.LoadPublic()
		if err != nil || len(publicKey) == 0 {
			http.NotFound(w, r)
			return
		}
		address, err := mail.ParseAddress(strings.TrimSpace(cfg.Server.Contact.Security.Email))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		at := strings.LastIndexByte(address.Address, '@')
		if at <= 0 || at == len(address.Address)-1 {
			http.NotFound(w, r)
			return
		}
		contactHost := strings.ToLower(strings.TrimSuffix(address.Address[at+1:], "."))
		_, requestHost, _ := resolvedURLParts(cfg, r)
		if requestHost == "" || !strings.EqualFold(requestHost, contactHost) {
			http.NotFound(w, r)
			return
		}
		if policy {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "public, max-age=3600")
			w.WriteHeader(http.StatusOK)
			return
		}
		local := strings.ToLower(address.Address[:at])
		if chi.URLParam(r, "hash") != wkdHash(local) {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(publicKey)
	}
}

func wkdHash(local string) string {
	digest := sha1.Sum([]byte(strings.ToLower(local)))
	var result strings.Builder
	var accumulator uint32
	var bits uint
	for _, value := range digest {
		accumulator = accumulator<<8 | uint32(value)
		bits += 8
		for bits >= 5 {
			bits -= 5
			result.WriteByte(zbase32Alphabet[(accumulator>>bits)&31])
		}
	}
	if bits > 0 {
		result.WriteByte(zbase32Alphabet[(accumulator<<(5-bits))&31])
	}
	return result.String()
}
