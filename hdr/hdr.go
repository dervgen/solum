// Package hdr provides pure-Go linear HDR Float16/Float32/Uint8 frame decoding,
// exposure and tone-mapping PNG rendering (ACES, AgX, Khronos PBR Neutral, Reinhard, Linear, False-Color EV),
// O(1) exact RGBA pixel probes, and windowed dual-frame visual regression metrics + NVIDIA FLIP heatmaps.
package hdr

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"strings"
)

// TonemapMode selects the HDR display curve.
type TonemapMode string

// Supported display transfer operators.
const (
	TonemapACES            TonemapMode = "aces"
	TonemapAgX             TonemapMode = "agx"
	TonemapPBRNeutral      TonemapMode = "pbr_neutral"
	TonemapReinhard        TonemapMode = "reinhard"
	TonemapLinear          TonemapMode = "linear"
	TonemapFalseColor      TonemapMode = "false_color"
	TonemapFalseColorOklab TonemapMode = "false_color_oklab"
)

// ChannelMode isolates specific linear channels during visualization.
type ChannelMode string

// Supported channel isolation views and comparison modes.
const (
	ChannelRGB   ChannelMode = "rgb"
	ChannelR     ChannelMode = "r"
	ChannelG     ChannelMode = "g"
	ChannelB     ChannelMode = "b"
	ChannelA     ChannelMode = "a"
	ChannelLuma  ChannelMode = "luma"
	DiffModeAbs  string      = "abs"
	DiffModeFlip string      = "flip"

	CompareSpaceAuto   string = ""
	CompareSpaceSRGB   string = "srgb"
	CompareSpaceLinear string = "linear"
	CompareSpaceACES   string = "aces"

	metricKeyFlipMean = "flip_mean"
)

// RenderOptions parameterizes HDR-to-PNG tone mapping.
type RenderOptions struct {
	Tonemap    TonemapMode
	Channel    ChannelMode
	ExposureEV float64
	Gamma      float64
}

// NormalizeTonemapMode maps canonical and alias tone-map mode names (e.g. "false-color", "clamp").
func NormalizeTonemapMode(raw string) TonemapMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "agx":
		return TonemapAgX
	case "pbr_neutral", "pbr-neutral", "khronos_pbr_neutral", "khronos-pbr-neutral", "khronos":
		return TonemapPBRNeutral
	case "reinhard":
		return TonemapReinhard
	case "linear", "clamp":
		return TonemapLinear
	case "false_color", "false-color", "falsecolor":
		return TonemapFalseColor
	case "false_color_oklab", "false-color-oklab", "falsecoloroklab", "oklab":
		return TonemapFalseColorOklab
	default:
		return TonemapACES
	}
}

// FrameStats summarizes linear dynamic range and anomaly counts of a decoded frame.
type FrameStats struct {
	MinLuma  float64 `json:"min_luma"`
	MaxLuma  float64 `json:"max_luma"`
	MeanLuma float64 `json:"mean_luma"`
	NaNCount uint64  `json:"nan_count"`
	InfCount uint64  `json:"inf_count"`
	Width    uint32  `json:"width"`
	Height   uint32  `json:"height"`
	Channels uint32  `json:"channels"`
}

// PixelProbe contains exact linear float values, luminance, EV, and display-mapped sRGB bytes at (X, Y).
type PixelProbe struct {
	Linear    [4]float64 `json:"linear"`
	Luminance float64    `json:"luminance"`
	EV        float64    `json:"ev"`
	X         uint32     `json:"x"`
	Y         uint32     `json:"y"`
	SRGB      [4]uint8   `json:"srgb"`
	OutOfSDR  bool       `json:"out_of_sdr"`
	HasNaN    bool       `json:"has_nan"`
	HasInf    bool       `json:"has_inf"`
}

// CompareResult holds pixel difference metrics, pass status, and optional error heatmap PNG.
type CompareResult struct {
	Metrics    map[string]float64 `json:"metrics"`
	Thresholds map[string]float64 `json:"thresholds"`
	Space      string             `json:"space"`
	DiffPNG    []byte             `json:"-"`
	Width      uint32             `json:"width"`
	Height     uint32             `json:"height"`
	Pass       bool               `json:"pass"`
}

// DecodedFrame stores normalized linear float32 RGBA pixel data for fast probing and rendering.
// Non-finite pixel values are preserved in RGBA so per-pixel probes accurately report NaN/Inf.
type DecodedFrame struct {
	RGBA         []float32
	Stats        FrameStats
	Width        uint32
	Height       uint32
	Channels     uint32
	SourceFormat PixelFormat
}

// Decode converts raw interleaved pixel bytes into a normalized linear RGBA float32 buffer.
func Decode(img RawImage) (*DecodedFrame, error) {
	bpc := img.Format.BytesPerComponent()
	if img.Width == 0 || img.Height == 0 || img.Channels == 0 || img.Channels > MaxImageChannels || bpc == 0 {
		return nil, fmt.Errorf("hdr: invalid image parameters %dx%dx%d fmt=%d", img.Width, img.Height, img.Channels, img.Format)
	}
	pixelCount := uint64(img.Width) * uint64(img.Height)
	if pixelCount > MaxImagePixels {
		return nil, fmt.Errorf("hdr: pixel count %d exceeds limit", pixelCount)
	}
	expectedBytes := pixelCount * uint64(img.Channels) * uint64(bpc)
	if uint64(len(img.Pixels)) != expectedBytes {
		return nil, fmt.Errorf("hdr: pixel length mismatch (%d != %d)", len(img.Pixels), expectedBytes)
	}

	rgba := make([]float32, pixelCount*4)
	minLuma := math.MaxFloat64
	maxLuma := -math.MaxFloat64
	var sumLuma float64
	var finitePixels uint64
	var nanCount, infCount uint64

	srcCh := int(img.Channels)
	stride := int(bpc)
	for px := uint64(0); px < pixelCount; px++ {
		var r, g, b float32
		a := float32(1.0)
		pxNonFinite := false
		baseIdx := int(px) * srcCh * stride
		for ch := 0; ch < srcCh && ch < 4; ch++ {
			off := baseIdx + ch*stride
			val := readComponent(img.Format, img.Pixels[off:off+stride])
			if math.IsNaN(float64(val)) {
				nanCount++
				pxNonFinite = true
			} else if math.IsInf(float64(val), 0) {
				infCount++
				pxNonFinite = true
			}
			switch ch {
			case 0:
				r = val
			case 1:
				g = val
			case 2:
				b = val
			case 3:
				a = val
			}
		}
		switch srcCh {
		case 1:
			g = r
			b = r
		case 2:
			b = 0
		}

		dstOff := int(px) * 4
		rgba[dstOff] = r
		rgba[dstOff+1] = g
		rgba[dstOff+2] = b
		rgba[dstOff+3] = a

		if !pxNonFinite {
			luma := 0.2126*float64(r) + 0.7152*float64(g) + 0.0722*float64(b)
			if luma < minLuma {
				minLuma = luma
			}
			if luma > maxLuma {
				maxLuma = luma
			}
			sumLuma += luma
			finitePixels++
		}
	}

	if finitePixels == 0 {
		minLuma = 0
		maxLuma = 0
	}

	return &DecodedFrame{
		RGBA:         rgba,
		Width:        img.Width,
		Height:       img.Height,
		Channels:     img.Channels,
		SourceFormat: img.Format,
		Stats: FrameStats{
			Width:    img.Width,
			Height:   img.Height,
			Channels: img.Channels,
			MinLuma:  minLuma,
			MaxLuma:  maxLuma,
			MeanLuma: sumLuma / math.Max(float64(finitePixels), 1.0),
			NaNCount: nanCount,
			InfCount: infCount,
		},
	}, nil
}

func readComponent(format PixelFormat, src []byte) float32 {
	switch format {
	case PixelFloat32:
		return math.Float32frombits(binary.LittleEndian.Uint32(src))
	case PixelFloat16:
		bits := binary.LittleEndian.Uint16(src)
		return float16ToFloat32(bits)
	case PixelUint8:
		return float32(srgbToLinear(float64(src[0]) / 255.0))
	default:
		return 0
	}
}

func validateFrameBuffer(frame *DecodedFrame) error {
	if frame == nil || frame.Width == 0 || frame.Height == 0 {
		return fmt.Errorf("hdr: frame is empty")
	}
	pixelCount := uint64(frame.Width) * uint64(frame.Height)
	if pixelCount > MaxImagePixels {
		return fmt.Errorf("hdr: frame dimensions %dx%d exceed max pixels %d", frame.Width, frame.Height, MaxImagePixels)
	}
	if uint64(len(frame.RGBA)) < pixelCount*4 {
		return fmt.Errorf("hdr: frame RGBA buffer too short (%d < %d)", len(frame.RGBA), pixelCount*4)
	}
	return nil
}

// RenderPNG converts the linear HDR frame into display-mapped sRGB PNG bytes.
func RenderPNG(frame *DecodedFrame, opts RenderOptions) ([]byte, error) {
	if err := validateFrameBuffer(frame); err != nil {
		return nil, err
	}
	opts = normalizeRenderOptions(opts)
	exposureMul := math.Pow(2.0, clampFloat(opts.ExposureEV, -12.0, 12.0))

	out := image.NewNRGBA(image.Rect(0, 0, int(frame.Width), int(frame.Height)))
	for y := 0; y < int(frame.Height); y++ {
		for x := 0; x < int(frame.Width); x++ {
			off := (y*int(frame.Width) + x) * 4
			lr := sanitizeRenderFloat(float64(frame.RGBA[off])) * exposureMul
			lg := sanitizeRenderFloat(float64(frame.RGBA[off+1])) * exposureMul
			lb := sanitizeRenderFloat(float64(frame.RGBA[off+2])) * exposureMul
			la := sanitizeRenderFloat(float64(frame.RGBA[off+3]))

			sr, sg, sb, sa := mapPixelToSRGB(lr, lg, lb, la, opts)
			out.SetNRGBA(x, y, color.NRGBA{R: sr, G: sg, B: sb, A: sa})
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, out); err != nil {
		return nil, fmt.Errorf("hdr: encode png: %w", err)
	}
	return buf.Bytes(), nil
}

// ProbePixel inspects exact linear values, luminance, EV, and mapped sRGB output at (x, y).
func ProbePixel(frame *DecodedFrame, x, y uint32, opts RenderOptions) (PixelProbe, error) {
	if err := validateFrameBuffer(frame); err != nil {
		return PixelProbe{}, err
	}
	if x >= frame.Width || y >= frame.Height {
		return PixelProbe{}, fmt.Errorf("hdr: probe (%d,%d) out of bounds %dx%d", x, y, frame.Width, frame.Height)
	}
	off := (int(y)*int(frame.Width) + int(x)) * 4
	return buildPixelProbe(
		x, y,
		float64(frame.RGBA[off]),
		float64(frame.RGBA[off+1]),
		float64(frame.RGBA[off+2]),
		float64(frame.RGBA[off+3]),
		opts,
	), nil
}

// ProbeRawPixel inspects a single pixel directly from its raw encoded bytes (channels * bpc),
// avoiding full-frame disk reads and decoding on interactive mouse hover/click probes.
func ProbeRawPixel(rawPixel []byte, channels uint32, format PixelFormat, x, y uint32, opts RenderOptions) (PixelProbe, error) {
	bpc := format.BytesPerComponent()
	if channels == 0 || channels > MaxImageChannels || bpc == 0 {
		return PixelProbe{}, fmt.Errorf("hdr: invalid pixel layout ch=%d fmt=%d", channels, format)
	}
	need := int(channels * bpc)
	if len(rawPixel) < need {
		return PixelProbe{}, fmt.Errorf("hdr: raw pixel buffer too short (%d < %d)", len(rawPixel), need)
	}
	stride := int(bpc)
	var r, g, b float64
	a := 1.0
	for ch := 0; ch < int(channels) && ch < 4; ch++ {
		off := ch * stride
		val := float64(readComponent(format, rawPixel[off:off+stride]))
		switch ch {
		case 0:
			r = val
		case 1:
			g = val
		case 2:
			b = val
		case 3:
			a = val
		}
	}
	switch channels {
	case 1:
		g = r
		b = r
	case 2:
		b = 0
	}
	return buildPixelProbe(x, y, r, g, b, a, opts), nil
}

func buildPixelProbe(x, y uint32, rawR, rawG, rawB, rawA float64, opts RenderOptions) PixelProbe {
	opts = normalizeRenderOptions(opts)
	hasNaN := math.IsNaN(rawR) || math.IsNaN(rawG) || math.IsNaN(rawB) || math.IsNaN(rawA)
	hasInf := math.IsInf(rawR, 0) || math.IsInf(rawG, 0) || math.IsInf(rawB, 0) || math.IsInf(rawA, 0)

	lr := sanitizeProbeFloat(rawR)
	lg := sanitizeProbeFloat(rawG)
	lb := sanitizeProbeFloat(rawB)
	la := sanitizeProbeFloat(rawA)

	luma := 0.2126*lr + 0.7152*lg + 0.0722*lb
	ev := math.Log2(math.Max(luma, 1e-6))

	exposureMul := math.Pow(2.0, clampFloat(opts.ExposureEV, -12.0, 12.0))
	sr, sg, sb, sa := mapPixelToSRGB(lr*exposureMul, lg*exposureMul, lb*exposureMul, la, opts)

	return PixelProbe{
		X:         x,
		Y:         y,
		Linear:    [4]float64{lr, lg, lb, la},
		Luminance: luma,
		EV:        ev,
		SRGB:      [4]uint8{sr, sg, sb, sa},
		OutOfSDR:  lr > 1.0 || lg > 1.0 || lb > 1.0,
		HasNaN:    hasNaN,
		HasInf:    hasInf,
	}
}

// CompareFrames computes PSNR, local windowed SSIM, MAE, MSE, RMSE, MaxAbsDiff,
// NVIDIA FLIP, HDR-FLIP, ITU-R BT.2124 DeltaE_ITP, and an amplified error heatmap PNG.
func CompareFrames(ref, cand *DecodedFrame, mode string, amplification float64, thresholds map[string]float64) (CompareResult, error) {
	return CompareFramesInSpace(ref, cand, mode, CompareSpaceAuto, amplification, thresholds)
}

// CompareFramesInSpace computes frame comparison metrics in an explicit comparison space
// ("srgb", "linear", "aces", or "" for auto: srgb for Uint8 LDR, aces for HDR Float16/32).
func CompareFramesInSpace(ref, cand *DecodedFrame, mode, space string, amplification float64, thresholds map[string]float64) (CompareResult, error) {
	if ref == nil || cand == nil {
		return CompareResult{}, fmt.Errorf("hdr: both reference and candidate frames are required")
	}
	if err := validateFrameBuffer(ref); err != nil {
		return CompareResult{}, fmt.Errorf("hdr: invalid reference frame: %w", err)
	}
	if err := validateFrameBuffer(cand); err != nil {
		return CompareResult{}, fmt.Errorf("hdr: invalid candidate frame: %w", err)
	}
	if ref.Width != cand.Width || ref.Height != cand.Height {
		return CompareResult{}, fmt.Errorf("hdr: dimension mismatch (%dx%d != %dx%d)", ref.Width, ref.Height, cand.Width, cand.Height)
	}
	if amplification <= 0 {
		amplification = 8.0
	}

	resolvedSpace := resolveCompareSpace(space, ref.SourceFormat, cand.SourceFormat)
	w := int(ref.Width)
	h := int(ref.Height)
	n := w * h
	nPixels := float64(n)

	diffImg := image.NewNRGBA(image.Rect(0, 0, w, h))
	refLuma := make([]float64, n)
	candLuma := make([]float64, n)
	absErrMap := make([]float64, n)
	refFlipSRGB := make([]float32, n*3)
	candFlipSRGB := make([]float32, n*3)

	var sumSq, sumAbs, maxAbs float64
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			idx := y*w + x
			off := idx * 4
			rr, rg, rb := mapCompareRGB(
				sanitizeRenderFloat(float64(ref.RGBA[off])),
				sanitizeRenderFloat(float64(ref.RGBA[off+1])),
				sanitizeRenderFloat(float64(ref.RGBA[off+2])),
				resolvedSpace,
			)
			cr, cg, cb := mapCompareRGB(
				sanitizeRenderFloat(float64(cand.RGBA[off])),
				sanitizeRenderFloat(float64(cand.RGBA[off+1])),
				sanitizeRenderFloat(float64(cand.RGBA[off+2])),
				resolvedSpace,
			)

			dr := math.Abs(rr - cr)
			dg := math.Abs(rg - cg)
			db := math.Abs(rb - cb)
			absErr := (dr + dg + db) / 3.0
			sqErr := (dr*dr + dg*dg + db*db) / 3.0

			refLuma[idx] = 0.2126*rr + 0.7152*rg + 0.0722*rb
			candLuma[idx] = 0.2126*cr + 0.7152*cg + 0.0722*cb
			absErrMap[idx] = absErr

			sumSq += sqErr
			sumAbs += absErr
			if absErr > maxAbs {
				maxAbs = absErr
			}

			fOff := idx * 3
			if resolvedSpace == CompareSpaceSRGB {
				refFlipSRGB[fOff] = float32(rr)
				refFlipSRGB[fOff+1] = float32(rg)
				refFlipSRGB[fOff+2] = float32(rb)
				candFlipSRGB[fOff] = float32(cr)
				candFlipSRGB[fOff+1] = float32(cg)
				candFlipSRGB[fOff+2] = float32(cb)
			} else {
				refFlipSRGB[fOff] = float32(linearToSRGB(rr))
				refFlipSRGB[fOff+1] = float32(linearToSRGB(rg))
				refFlipSRGB[fOff+2] = float32(linearToSRGB(rb))
				candFlipSRGB[fOff] = float32(linearToSRGB(cr))
				candFlipSRGB[fOff+1] = float32(linearToSRGB(cg))
				candFlipSRGB[fOff+2] = float32(linearToSRGB(cb))
			}
		}
	}

	flipRes, err := ComputeFLIP(refFlipSRGB, candFlipSRGB, w, h, DefaultFlipPPD)
	if err != nil {
		return CompareResult{}, fmt.Errorf("hdr: compute flip: %w", err)
	}

	hdrFlipRes, err := ComputeHDRFLIP(ref.RGBA, cand.RGBA, w, h, 4, DefaultFlipPPD, TonemapACES)
	if err != nil {
		return CompareResult{}, fmt.Errorf("hdr: compute hdr-flip: %w", err)
	}
	itpRes, err := ComputeDeltaEITP(ref.RGBA, cand.RGBA, w, h, 4, DefaultBT2408PaperWhiteNits)
	if err != nil {
		return CompareResult{}, fmt.Errorf("hdr: compute delta_e_itp: %w", err)
	}

	useFlipHeatmap := mode == DiffModeFlip || mode == "perceptual"
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			idx := y*w + x
			scalarErr := absErrMap[idx]
			if useFlipHeatmap {
				scalarErr = float64(flipRes.ErrorMap[idx])
			}
			diffImg.SetNRGBA(x, y, heatmapColor(clampUnit(scalarErr*amplification)))
		}
	}

	mse := sumSq / math.Max(nPixels, 1.0)
	rmse := math.Sqrt(mse)
	mae := sumAbs / math.Max(nPixels, 1.0)
	psnr := 100.0
	if mse > 1e-12 {
		psnr = 10.0 * math.Log10(1.0/mse)
	}
	ssim := computeWindowedSSIM(refLuma, candLuma, w, h)

	metrics := map[string]float64{
		"psnr":             psnr,
		"ssim":             ssim,
		"mse":              mse,
		"rmse":             rmse,
		"mae":              mae,
		"max_abs_diff":     maxAbs,
		metricKeyFlipMean:  flipRes.Mean,
		"flip_median":      flipRes.Median,
		"flip_p75":         flipRes.P75,
		"flip_p95":         flipRes.P95,
		"flip_p99":         flipRes.P99,
		"flip_max":         flipRes.Max,
		"hdr_flip_mean":    hdrFlipRes.Mean,
		"hdr_flip_p95":     hdrFlipRes.P95,
		"delta_e_itp_mean": itpRes.Mean,
		"delta_e_itp_p95":  itpRes.P95,
		"perceptual_diff":  flipRes.Mean,
		"flip_approx":      flipRes.Mean,
	}

	passed := evaluateThresholds(metrics, thresholds)
	// Ensure no NaN/Inf metric values ever break JSON marshaling in HTTP handlers;
	// evaluateThresholds has already evaluated raw metrics fail-closed above.
	for k, v := range metrics {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			delete(metrics, k)
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, diffImg); err != nil {
		return CompareResult{}, fmt.Errorf("hdr: encode diff png: %w", err)
	}

	return CompareResult{
		Width:      ref.Width,
		Height:     ref.Height,
		Space:      resolvedSpace,
		Metrics:    metrics,
		Thresholds: thresholds,
		Pass:       passed,
		DiffPNG:    pngBuf.Bytes(),
	}, nil
}

func resolveCompareSpace(space string, fmtA, fmtB PixelFormat) string {
	switch strings.ToLower(strings.TrimSpace(space)) {
	case CompareSpaceSRGB:
		return CompareSpaceSRGB
	case CompareSpaceLinear:
		return CompareSpaceLinear
	case CompareSpaceACES:
		return CompareSpaceACES
	default:
		if fmtA == PixelUint8 && fmtB == PixelUint8 {
			return CompareSpaceSRGB
		}
		return CompareSpaceACES
	}
}

func mapCompareRGB(r, g, b float64, space string) (float64, float64, float64) {
	cr, cg, cb := clampNonNeg(r), clampNonNeg(g), clampNonNeg(b)
	switch space {
	case CompareSpaceSRGB:
		return linearToSRGB(cr), linearToSRGB(cg), linearToSRGB(cb)
	case CompareSpaceLinear:
		return clampUnit(cr), clampUnit(cg), clampUnit(cb)
	default:
		return toneACESHill(cr, cg, cb)
	}
}

func computeWindowedSSIM(refL, candL []float64, w, h int) float64 {
	if w == 0 || h == 0 || len(refL) != w*h || len(candL) != w*h {
		return 1.0
	}
	winW := min(8, w)
	winH := min(8, h)

	stride := w + 1
	satSize := (h + 1) * stride
	satX := make([]float64, satSize)
	satY := make([]float64, satSize)
	satXX := make([]float64, satSize)
	satYY := make([]float64, satSize)
	satXY := make([]float64, satSize)

	for y := 0; y < h; y++ {
		var rowX, rowY, rowXX, rowYY, rowXY float64
		prevRow := y * stride
		curRow := (y + 1) * stride
		for x := 0; x < w; x++ {
			xv := refL[y*w+x]
			yv := candL[y*w+x]
			rowX += xv
			rowY += yv
			rowXX += xv * xv
			rowYY += yv * yv
			rowXY += xv * yv

			satX[curRow+x+1] = satX[prevRow+x+1] + rowX
			satY[curRow+x+1] = satY[prevRow+x+1] + rowY
			satXX[curRow+x+1] = satXX[prevRow+x+1] + rowXX
			satYY[curRow+x+1] = satYY[prevRow+x+1] + rowYY
			satXY[curRow+x+1] = satXY[prevRow+x+1] + rowXY
		}
	}

	rectSum := func(sat []float64, x0, y0, x1, y1 int) float64 {
		return sat[y1*stride+x1] - sat[y0*stride+x1] - sat[y1*stride+x0] + sat[y0*stride+x0]
	}

	const c1 = 0.01 * 0.01
	const c2 = 0.03 * 0.03
	invArea := 1.0 / float64(winW*winH)

	var ssimSum float64
	var windows int
	for y0 := 0; y0+winH <= h; y0++ {
		y1 := y0 + winH
		for x0 := 0; x0+winW <= w; x0++ {
			x1 := x0 + winW
			muX := rectSum(satX, x0, y0, x1, y1) * invArea
			muY := rectSum(satY, x0, y0, x1, y1) * invArea
			varX := math.Max(0, rectSum(satXX, x0, y0, x1, y1)*invArea-muX*muX)
			varY := math.Max(0, rectSum(satYY, x0, y0, x1, y1)*invArea-muY*muY)
			covXY := rectSum(satXY, x0, y0, x1, y1)*invArea - muX*muY

			num := (2*muX*muY + c1) * (2*covXY + c2)
			den := (muX*muX + muY*muY + c1) * (varX + varY + c2)
			if den > 0 {
				ssimSum += clampFloat(num/den, 0.0, 1.0)
			} else {
				ssimSum += 1.0
			}
			windows++
		}
	}
	if windows == 0 {
		return 1.0
	}
	return clampFloat(ssimSum/float64(windows), 0.0, 1.0)
}

func evaluateThresholds(metrics, thresholds map[string]float64) bool {
	if len(thresholds) == 0 {
		return true
	}
	for k, limit := range thresholds {
		upperBound := isUpperBoundMetric(k)
		metricKey := k
		if len(metricKey) > 4 && (metricKey[len(metricKey)-4:] == "_min" || metricKey[len(metricKey)-4:] == "_max") {
			metricKey = metricKey[:len(metricKey)-4]
		}
		val, ok := metrics[k]
		if !ok {
			val, ok = metrics[metricKey]
		}
		if !ok && (metricKey == DiffModeFlip || metricKey == metricKeyFlipMean) {
			val, ok = metrics[metricKeyFlipMean]
		}
		if !ok {
			continue
		}
		if math.IsNaN(val) || math.IsInf(val, 0) || math.IsNaN(limit) || math.IsInf(limit, 0) {
			return false
		}
		if upperBound && val > limit {
			return false
		}
		if !upperBound && val < limit {
			return false
		}
	}
	return true
}

func isUpperBoundMetric(key string) bool {
	if strings.HasSuffix(key, "_max") {
		return true
	}
	switch key {
	case "mse", "mae", "rmse", "max_abs_diff", DiffModeFlip, metricKeyFlipMean, "flip_median", "flip_p75", "flip_p95", "flip_p99", "flip_max", "hdr_flip_mean", "hdr_flip_p95", "delta_e_itp_mean", "delta_e_itp_p95", "flip_approx", "perceptual_diff", "l1", "l2", "error":
		return true
	default:
		return false
	}
}

func normalizeRenderOptions(opts RenderOptions) RenderOptions {
	if opts.Tonemap == "" {
		opts.Tonemap = TonemapACES
	} else {
		opts.Tonemap = NormalizeTonemapMode(string(opts.Tonemap))
	}
	if opts.Channel == "" {
		opts.Channel = ChannelRGB
	}
	if opts.Gamma < 0.1 || opts.Gamma > 10.0 {
		opts.Gamma = 0
	}
	return opts
}

func mapPixelToSRGB(r, g, b, a float64, opts RenderOptions) (uint8, uint8, uint8, uint8) {
	switch opts.Channel {
	case ChannelR:
		g, b = r, r
	case ChannelG:
		r, b = g, g
	case ChannelB:
		r, g = b, b
	case ChannelA:
		return floatToByte(a), floatToByte(a), floatToByte(a), 255
	case ChannelLuma:
		l := 0.2126*r + 0.7152*g + 0.0722*b
		r, g, b = l, l, l
	}

	cr, cg, cb := clampNonNeg(r), clampNonNeg(g), clampNonNeg(b)

	if opts.Tonemap == TonemapFalseColor {
		luma := 0.2126*cr + 0.7152*cg + 0.0722*cb
		c := falseColorEV(luma)
		return c.R, c.G, c.B, floatToByte(clampUnit(a))
	}
	if opts.Tonemap == TonemapFalseColorOklab {
		luma := 0.2126*cr + 0.7152*cg + 0.0722*cb
		c := falseColorEVOklab(luma)
		return c.R, c.G, c.B, floatToByte(clampUnit(a))
	}

	var tr, tg, tb float64
	switch opts.Tonemap {
	case TonemapAgX:
		tr, tg, tb = toneAgXLinear(cr, cg, cb)
	case TonemapPBRNeutral:
		tr, tg, tb = toneKhronosPBRNeutral(cr, cg, cb)
	case TonemapACES:
		tr, tg, tb = toneACESHill(cr, cg, cb)
	default:
		tr = applyScalarTonemap(cr, opts.Tonemap)
		tg = applyScalarTonemap(cg, opts.Tonemap)
		tb = applyScalarTonemap(cb, opts.Tonemap)
	}

	return floatToByte(applyDisplayOETF(tr, opts.Gamma)),
		floatToByte(applyDisplayOETF(tg, opts.Gamma)),
		floatToByte(applyDisplayOETF(tb, opts.Gamma)),
		floatToByte(clampUnit(a))
}

func applyDisplayOETF(v, gamma float64) float64 {
	u := clampUnit(v)
	if gamma > 0 && math.Abs(gamma-2.2) > 1e-3 {
		return math.Pow(u, 1.0/gamma)
	}
	return linearToSRGB(u)
}

func applyScalarTonemap(v float64, mode TonemapMode) float64 {
	switch mode {
	case TonemapLinear:
		return clampUnit(v)
	case TonemapReinhard:
		return clampUnit(v / (1.0 + v))
	default:
		return toneACES(v)
	}
}

func toneAgXLinear(r, g, b float64) (float64, float64, float64) {
	ir := math.Max(0.842479062253094*r+0.0784335999999992*g+0.0792237451477643*b, 1e-10)
	ig := math.Max(0.0423282422610123*r+0.878468636469772*g+0.0791661274605434*b, 1e-10)
	ib := math.Max(0.0423756549057051*r+0.0784336*g+0.879142973793104*b, 1e-10)

	const (
		minEV = -12.47393
		maxEV = 4.026069
		span  = maxEV - minEV
	)
	encode := func(v float64) float64 {
		x := clampUnit((math.Log2(v) - minEV) / span)
		return clampNonNeg((((((15.5*x-40.14)*x+31.96)*x-6.868)*x+0.4298)*x+0.1191)*x - 0.00232)
	}
	sr, sg, sb := encode(ir), encode(ig), encode(ib)

	lr, lg, lb := math.Pow(sr, 2.2), math.Pow(sg, 2.2), math.Pow(sb, 2.2)

	or := clampUnit(clampNonNeg(1.19687900512017*lr - 0.0528968517574562*lg - 0.0529716355144438*lb))
	og := clampUnit(clampNonNeg(-0.0980208811401368*lr + 1.15190312990417*lg - 0.0980434501171241*lb))
	ob := clampUnit(clampNonNeg(-0.0990297440797205*lr - 0.0989611768448433*lg + 1.15107367264116*lb))

	return or, og, ob
}

func toneACESHill(r, g, b float64) (float64, float64, float64) {
	cr, cg, cb := clampNonNeg(r), clampNonNeg(g), clampNonNeg(b)
	vr := 0.59719*cr + 0.35458*cg + 0.04823*cb
	vg := 0.07600*cr + 0.90834*cg + 0.01566*cb
	vb := 0.02840*cr + 0.13383*cg + 0.83777*cb

	fit := func(x float64) float64 {
		if math.IsNaN(x) {
			return 0
		}
		if math.IsInf(x, 1) || x >= 1e9 {
			return 1.0 / 0.983729
		}
		a := x*(x+0.0245786) - 0.000090537
		den := x*(0.983729*x+0.4329510) + 0.238081
		return a / math.Max(den, 1e-6)
	}
	fr, fg, fb := fit(vr), fit(vg), fit(vb)

	or := 1.60475*fr - 0.53108*fg - 0.07367*fb
	og := -0.10208*fr + 1.10813*fg - 0.00605*fb
	ob := -0.00327*fr - 0.07276*fg + 1.07602*fb
	return clampUnit(or), clampUnit(og), clampUnit(ob)
}

func toneKhronosPBRNeutral(r, g, b float64) (float64, float64, float64) {
	const (
		startCompression = 0.8 - 0.04
		desaturation     = 0.15
		d                = 1.0 - startCompression
	)
	cr, cg, cb := clampNonNeg(r), clampNonNeg(g), clampNonNeg(b)
	x := math.Min(cr, math.Min(cg, cb))
	offset := 0.04
	if x < 0.08 {
		offset = x - 6.25*x*x
	}
	cr = math.Max(0, cr-offset)
	cg = math.Max(0, cg-offset)
	cb = math.Max(0, cb-offset)

	peak := math.Max(cr, math.Max(cg, cb))
	if peak < startCompression {
		return clampUnit(cr), clampUnit(cg), clampUnit(cb)
	}
	if math.IsInf(peak, 1) {
		return 1.0, 1.0, 1.0
	}
	newPeak := 1.0 - (d*d)/(peak+d-startCompression)
	scale := 1.0
	if peak > 1e-8 {
		scale = newPeak / peak
	}
	cr *= scale
	cg *= scale
	cb *= scale
	desat := 1.0 - 1.0/(desaturation*(peak-newPeak)+1.0)
	return clampUnit(cr + (newPeak-cr)*desat),
		clampUnit(cg + (newPeak-cg)*desat),
		clampUnit(cb + (newPeak-cb)*desat)
}

func falseColorEVOklab(luma float64) color.NRGBA {
	ev := math.Log2(math.Max(luma, 1e-6) / 0.18)
	type labStop struct {
		ev, l, a, b float64
	}
	stops := [...]labStop{
		{-6.0, 0.25, -0.02, -0.14},
		{-4.0, 0.42, -0.06, -0.16},
		{-2.0, 0.65, -0.12, -0.06},
		{0.0, 0.72, -0.14, 0.10},
		{2.0, 0.86, -0.02, 0.16},
		{4.0, 0.62, 0.22, 0.10},
		{6.0, 0.94, 0.08, -0.06},
	}
	sample := func(l, a, b float64) color.NRGBA {
		lr, lg, lb := oklabToLinearSRGB(l, a, b)
		return color.NRGBA{
			R: floatToByte(linearToSRGB(lr)),
			G: floatToByte(linearToSRGB(lg)),
			B: floatToByte(linearToSRGB(lb)),
			A: 255,
		}
	}
	if ev <= stops[0].ev {
		return sample(stops[0].l, stops[0].a, stops[0].b)
	}
	last := stops[len(stops)-1]
	if ev >= last.ev {
		return sample(last.l, last.a, last.b)
	}
	for i := 0; i < len(stops)-1; i++ {
		s0, s1 := stops[i], stops[i+1]
		if ev >= s0.ev && ev <= s1.ev {
			t := (ev - s0.ev) / (s1.ev - s0.ev)
			return sample(s0.l+(s1.l-s0.l)*t, s0.a+(s1.a-s0.a)*t, s0.b+(s1.b-s0.b)*t)
		}
	}
	return sample(stops[3].l, stops[3].a, stops[3].b)
}

func oklabToLinearSRGB(l, a, b float64) (float64, float64, float64) {
	lComp := l + 0.3963377774*a + 0.2158037573*b
	mComp := l - 0.1055613458*a - 0.0638541728*b
	sComp := l - 0.0894841775*a - 1.2914855480*b
	ll := lComp * lComp * lComp
	mm := mComp * mComp * mComp
	ss := sComp * sComp * sComp
	return 4.0767416621*ll - 3.3077115913*mm + 0.2309699292*ss,
		-1.2684380046*ll + 2.6097574011*mm - 0.3413193965*ss,
		-0.0041960863*ll - 0.7034186147*mm + 1.7076147010*ss
}

func falseColorEV(luma float64) color.NRGBA {
	ev := math.Log2(math.Max(luma, 1e-6) / 0.18)
	type stop struct {
		ev      float64
		r, g, b float64
	}
	stops := [...]stop{
		{-6.0, 0.05, 0.05, 0.25},
		{-4.0, 0.08, 0.25, 0.85},
		{-2.0, 0.05, 0.72, 0.85},
		{0.0, 0.20, 0.78, 0.32},
		{2.0, 0.95, 0.88, 0.15},
		{4.0, 0.95, 0.22, 0.12},
		{6.0, 0.98, 0.92, 0.98},
	}
	if ev <= stops[0].ev {
		return color.NRGBA{R: floatToByte(stops[0].r), G: floatToByte(stops[0].g), B: floatToByte(stops[0].b), A: 255}
	}
	last := stops[len(stops)-1]
	if ev >= last.ev {
		return color.NRGBA{R: floatToByte(last.r), G: floatToByte(last.g), B: floatToByte(last.b), A: 255}
	}
	for i := 0; i < len(stops)-1; i++ {
		a, b := stops[i], stops[i+1]
		if ev >= a.ev && ev <= b.ev {
			t := (ev - a.ev) / (b.ev - a.ev)
			return color.NRGBA{
				R: floatToByte(a.r + (b.r-a.r)*t),
				G: floatToByte(a.g + (b.g-a.g)*t),
				B: floatToByte(a.b + (b.b-a.b)*t),
				A: 255,
			}
		}
	}
	return color.NRGBA{R: 128, G: 128, B: 128, A: 255}
}

func toneACES(x float64) float64 {
	r, _, _ := toneACESHill(x, x, x)
	return r
}

func linearToSRGB(v float64) float64 {
	u := clampUnit(v)
	if u <= 0.0031308 {
		return 12.92 * u
	}
	return 1.055*math.Pow(u, 1.0/2.4) - 0.055
}

func srgbToLinear(v float64) float64 {
	u := clampUnit(v)
	if u <= 0.04045 {
		return u / 12.92
	}
	return math.Pow((u+0.055)/1.055, 2.4)
}

func heatmapColor(t float64) color.NRGBA {
	u := clampUnit(t)
	if u < 0.33 {
		k := u / 0.33
		return color.NRGBA{R: floatToByte(0.08 + 0.25*k), G: floatToByte(0.08 + 0.14*k), B: floatToByte(0.14 + 0.65*k), A: 255}
	}
	if u < 0.66 {
		k := (u - 0.33) / 0.33
		return color.NRGBA{R: floatToByte(0.33 + 0.65*k), G: floatToByte(0.22 + 0.28*k), B: floatToByte(0.79 * (1.0 - 0.7*k)), A: 255}
	}
	k := (u - 0.66) / 0.34
	return color.NRGBA{R: floatToByte(0.98 + 0.02*k), G: floatToByte(0.50 + 0.50*k), B: floatToByte(0.24 + 0.76*k), A: 255}
}

func sanitizeRenderFloat(v float64) float64 {
	if math.IsNaN(v) {
		return 0
	}
	if math.IsInf(v, 1) {
		return 65504.0
	}
	if math.IsInf(v, -1) {
		return -65504.0
	}
	return v
}

func sanitizeProbeFloat(v float64) float64 {
	return sanitizeRenderFloat(v)
}

func floatToByte(v float64) uint8 {
	u := math.Round(clampUnit(v) * 255.0)
	if u < 0 {
		return 0
	}
	if u > 255 {
		return 255
	}
	return uint8(u)
}

func clampNonNeg(v float64) float64 {
	if v < 0 || math.IsNaN(v) {
		return 0
	}
	return v
}

func clampUnit(v float64) float64 {
	return clampFloat(v, 0.0, 1.0)
}

func clampFloat(v, low, high float64) float64 {
	if math.IsNaN(v) {
		return low
	}
	if v < low {
		return low
	}
	if v > high {
		return high
	}
	return v
}
