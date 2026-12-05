package server

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestScaleBrandingImageCreatesFittedAndCroppedSizes(t *testing.T) {
	source := image.NewRGBA(image.Rect(0, 0, 40, 20))
	for y := 0; y < 20; y++ {
		for x := 0; x < 40; x++ {
			source.Set(x, y, color.RGBA{R: 255, A: 255})
		}
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, source); err != nil {
		t.Fatal(err)
	}

	fitted, err := scaleBrandingImage(encoded.Bytes(), 16, 16, "contain")
	if err != nil {
		t.Fatal(err)
	}
	fittedImage, err := png.Decode(bytes.NewReader(fitted))
	if err != nil {
		t.Fatal(err)
	}
	if got := fittedImage.Bounds().Size(); got != image.Pt(16, 16) {
		t.Fatalf("fitted size = %v, want 16x16", got)
	}
	if _, _, _, alpha := fittedImage.At(0, 0).RGBA(); alpha != 0 {
		t.Fatalf("fit background alpha = %d, want transparent", alpha)
	}

	cropped, err := scaleBrandingImage(encoded.Bytes(), 1200, 630, "cover")
	if err != nil {
		t.Fatal(err)
	}
	croppedImage, err := png.Decode(bytes.NewReader(cropped))
	if err != nil {
		t.Fatal(err)
	}
	if got := croppedImage.Bounds().Size(); got != image.Pt(1200, 630) {
		t.Fatalf("cropped size = %v, want 1200x630", got)
	}
}

func TestBrandingImageValidationRejectsMismatchedAndMalformedData(t *testing.T) {
	if validBrandingImageBytes([]byte("<html>bad</html>"), "image/svg+xml") {
		t.Fatal("non-SVG document passed image validation")
	}
	if validBrandingImageBytes([]byte("not a PNG"), "image/png") {
		t.Fatal("invalid PNG passed image validation")
	}
	if _, _, err := decodeBrandingDataURI("data:image/png;base64,bm90LWEtcG5n"); err == nil {
		t.Fatal("malformed PNG data URI was accepted")
	}
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, image.NewRGBA(image.Rect(0, 0, 1, 1))); err != nil {
		t.Fatal(err)
	}
	dataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(encoded.Bytes())
	decoded, mediaType, err := decodeBrandingDataURI(dataURI)
	if err != nil || mediaType != "image/png" || !bytes.Equal(decoded, encoded.Bytes()) {
		t.Fatalf("valid PNG data URI decode = %q, %q, %v", mediaType, decoded, err)
	}
}
