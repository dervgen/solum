package hdr

import (
	"fmt"
	"math"
	"sort"
)

// DefaultBT2408PaperWhiteNits is the canonical ITU-R BT.2408 diffuse white luminance anchor.
const DefaultBT2408PaperWhiteNits float64 = 203.0

// MultiExposureFlipResult stores multi-exposure HDR-FLIP statistics and per-pixel max error map [0, 1].
type MultiExposureFlipResult struct {
	ErrorMap            []float32
	Mean                float64
	Median              float64
	P95                 float64
	P99                 float64
	Max                 float64
	StartEV             float64
	StopEV              float64
	NumExposures        int
	NonFinitePixelCount uint64
}

// DeltaEITPResult stores ITU-R BT.2124 DeltaE_ITP statistics and per-pixel error map.
type DeltaEITPResult struct {
	ErrorMap            []float32
	Mean                float64
	P95                 float64
	Max                 float64
	NonFinitePixelCount uint64
}

// ComputeDeltaEITP evaluates ITU-R BT.2124 perceptual HDR color difference.
// stride must be 3 (RGB) or 4 (RGBA).
func ComputeDeltaEITP(ref, test []float32, width, height, stride int, whiteNits float64) (DeltaEITPResult, error) {
	if width <= 0 || height <= 0 {
		return DeltaEITPResult{}, fmt.Errorf("hdr: invalid DeltaE_ITP dimensions %dx%d", width, height)
	}
	if uint64(width)*uint64(height) > MaxImagePixels {
		return DeltaEITPResult{}, fmt.Errorf("hdr: DeltaE_ITP dimensions %dx%d exceed max pixels %d", width, height, MaxImagePixels)
	}
	if stride != 3 && stride != 4 {
		return DeltaEITPResult{}, fmt.Errorf("hdr: unsupported pixel stride %d (expected 3 or 4)", stride)
	}
	if !isFiniteF64(whiteNits) || whiteNits <= 0 {
		return DeltaEITPResult{}, fmt.Errorf("hdr: whiteNits must be finite and positive, got %g", whiteNits)
	}
	numPixels := width * height
	need := numPixels * stride
	if len(ref) < need || len(test) < need {
		return DeltaEITPResult{}, fmt.Errorf("hdr: DeltaE_ITP buffer too short (%d, %d < %d)", len(ref), len(test), need)
	}

	errMap := make([]float32, numPixels)
	valid := make([]float64, 0, numPixels)
	scale := whiteNits / 10000.0
	var sum float64
	var maxErr float64
	var nonFinite uint64

	for i := 0; i < numPixels; i++ {
		off := i * stride
		r0, g0, b0 := float64(ref[off]), float64(ref[off+1]), float64(ref[off+2])
		r1, g1, b1 := float64(test[off]), float64(test[off+1]), float64(test[off+2])
		if !isFiniteF64(r0) || !isFiniteF64(g0) || !isFiniteF64(b0) ||
			!isFiniteF64(r1) || !isFiniteF64(g1) || !isFiniteF64(b1) {
			nonFinite++
			errMap[i] = float32(math.NaN())
			continue
		}
		x0, y0, z0 := linearSRGBToRec2020(r0, g0, b0)
		x1, y1, z1 := linearSRGBToRec2020(r1, g1, b1)
		i0, t0, p0 := linearRec2020ToICtCp(x0*scale, y0*scale, z0*scale)
		i1, t1, p1 := linearRec2020ToICtCp(x1*scale, y1*scale, z1*scale)
		di := i0 - i1
		dt := 0.5 * (t0 - t1)
		dp := p0 - p1
		de := 720.0 * math.Sqrt(di*di+dt*dt+dp*dp)
		errMap[i] = float32(de)
		if de > maxErr {
			maxErr = de
		}
		sum += de
		valid = append(valid, de)
	}

	res := DeltaEITPResult{
		ErrorMap:            errMap,
		Max:                 maxErr,
		NonFinitePixelCount: nonFinite,
	}
	if len(valid) > 0 {
		res.Mean = sum / float64(len(valid))
		sort.Float64s(valid)
		res.P95 = percentileF64(valid, 0.95)
	} else {
		res.Mean = math.NaN()
	}
	return res, nil
}

// ComputeHDRFLIP evaluates multi-exposure bracketed HDR-FLIP.
// stride must be 3 (RGB) or 4 (RGBA).
func ComputeHDRFLIP(ref, test []float32, width, height, stride int, ppd float32, mode TonemapMode) (MultiExposureFlipResult, error) {
	if width <= 0 || height <= 0 {
		return MultiExposureFlipResult{}, fmt.Errorf("hdr: invalid HDR-FLIP dimensions %dx%d", width, height)
	}
	if uint64(width)*uint64(height) > MaxImagePixels {
		return MultiExposureFlipResult{}, fmt.Errorf("hdr: HDR-FLIP dimensions %dx%d exceed max pixels %d", width, height, MaxImagePixels)
	}
	if stride != 3 && stride != 4 {
		return MultiExposureFlipResult{}, fmt.Errorf("hdr: unsupported pixel stride %d (expected 3 or 4)", stride)
	}
	numPixels := width * height
	need := numPixels * stride
	if len(ref) < need || len(test) < need {
		return MultiExposureFlipResult{}, fmt.Errorf("hdr: HDR-FLIP buffer too short (%d, %d < %d)", len(ref), len(test), need)
	}

	lumas := make([]float64, 0, numPixels)
	var maxLum float64
	for i := 0; i < numPixels; i++ {
		off := i * stride
		r, g, b := float64(ref[off]), float64(ref[off+1]), float64(ref[off+2])
		if !isFiniteF64(r) || !isFiniteF64(g) || !isFiniteF64(b) {
			continue
		}
		y := math.Max(0, 0.212639006*r+0.715168679*g+0.072192315*b)
		if y > 1e-6 {
			lumas = append(lumas, y)
			if y > maxLum {
				maxLum = y
			}
		}
	}

	var startEV, stopEV float64
	if len(lumas) > 0 {
		sort.Float64s(lumas)
		medLum := lumas[len(lumas)/2]
		startEV = clampFloat(math.Log2(0.85/math.Max(maxLum, 1e-4)), -12.0, 12.0)
		stopEV = clampFloat(math.Log2(0.18/math.Max(medLum, 1e-4)), startEV, 12.0)
	}
	if stopEV < startEV {
		startEV, stopEV = stopEV, startEV
	}
	steps := int(math.Ceil(stopEV-startEV)) + 1
	if steps < 2 {
		steps = 2
	}
	if steps > 16 {
		steps = 16
	}

	maxErrMap := make([]float32, numPixels)
	refSRGB := make([]float32, numPixels*3)
	testSRGB := make([]float32, numPixels*3)

	normalized := NormalizeTonemapMode(string(mode))
	for s := 0; s < steps; s++ {
		t := 0.0
		if steps > 1 {
			t = float64(s) / float64(steps-1)
		}
		ev := startEV + t*(stopEV-startEV)
		scale := math.Exp2(ev)
		for i := 0; i < numPixels; i++ {
			off := i * stride
			rr, rg, rb := mapTonemapRGB(
				sanitizeRenderFloat(float64(ref[off]))*scale,
				sanitizeRenderFloat(float64(ref[off+1]))*scale,
				sanitizeRenderFloat(float64(ref[off+2]))*scale,
				normalized,
			)
			tr, tg, tb := mapTonemapRGB(
				sanitizeRenderFloat(float64(test[off]))*scale,
				sanitizeRenderFloat(float64(test[off+1]))*scale,
				sanitizeRenderFloat(float64(test[off+2]))*scale,
				normalized,
			)
			fOff := i * 3
			refSRGB[fOff] = float32(linearToSRGB(rr))
			refSRGB[fOff+1] = float32(linearToSRGB(rg))
			refSRGB[fOff+2] = float32(linearToSRGB(rb))
			testSRGB[fOff] = float32(linearToSRGB(tr))
			testSRGB[fOff+1] = float32(linearToSRGB(tg))
			testSRGB[fOff+2] = float32(linearToSRGB(tb))
		}
		stepRes, err := ComputeFLIP(refSRGB, testSRGB, width, height, ppd)
		if err != nil {
			return MultiExposureFlipResult{}, err
		}
		for i := 0; i < numPixels; i++ {
			e := stepRes.ErrorMap[i]
			if isFiniteF32(e) && e > maxErrMap[i] {
				maxErrMap[i] = e
			}
		}
	}

	valid := make([]float64, 0, numPixels)
	var sum float64
	var maxErr float64
	var nonFinite uint64
	for i := 0; i < numPixels; i++ {
		off := i * stride
		if !isFiniteF64(float64(ref[off])) || !isFiniteF64(float64(ref[off+1])) || !isFiniteF64(float64(ref[off+2])) ||
			!isFiniteF64(float64(test[off])) || !isFiniteF64(float64(test[off+1])) || !isFiniteF64(float64(test[off+2])) {
			nonFinite++
			maxErrMap[i] = float32(math.NaN())
			continue
		}
		e := float64(maxErrMap[i])
		sum += e
		if e > maxErr {
			maxErr = e
		}
		valid = append(valid, e)
	}

	res := MultiExposureFlipResult{
		ErrorMap:            maxErrMap,
		Max:                 maxErr,
		StartEV:             startEV,
		StopEV:              stopEV,
		NumExposures:        steps,
		NonFinitePixelCount: nonFinite,
	}
	if len(valid) > 0 {
		res.Mean = sum / float64(len(valid))
		sort.Float64s(valid)
		res.Median = percentileF64(valid, 0.50)
		res.P95 = percentileF64(valid, 0.95)
		res.P99 = percentileF64(valid, 0.99)
	} else {
		res.Mean = math.NaN()
	}
	return res, nil
}

func mapTonemapRGB(r, g, b float64, mode TonemapMode) (float64, float64, float64) {
	cr, cg, cb := clampNonNeg(r), clampNonNeg(g), clampNonNeg(b)
	switch mode {
	case TonemapAgX:
		return toneAgXLinear(cr, cg, cb)
	case TonemapPBRNeutral:
		return toneKhronosPBRNeutral(cr, cg, cb)
	case TonemapReinhard:
		reinhard := func(v float64) float64 {
			if math.IsInf(v, 1) {
				return 1.0
			}
			return clampUnit(v / (1.0 + v))
		}
		return reinhard(cr), reinhard(cg), reinhard(cb)
	case TonemapLinear:
		return clampUnit(cr), clampUnit(cg), clampUnit(cb)
	default:
		return toneACESHill(cr, cg, cb)
	}
}

func linearSRGBToRec2020(r, g, b float64) (float64, float64, float64) {
	x := 0.412390799*r + 0.357584339*g + 0.180480788*b
	y := 0.212639006*r + 0.715168679*g + 0.072192315*b
	z := 0.019330819*r + 0.119194780*g + 0.950532152*b
	return 1.716651188*x - 0.355670784*y - 0.253366281*z,
		-0.666684352*x + 1.616481237*y + 0.015768546*z,
		0.017639857*x - 0.042770613*y + 0.942103121*z
}

func linearToPQST2084(v float64) float64 {
	const (
		m1 = 2610.0 / 16384.0
		m2 = (2523.0 / 4096.0) * 128.0
		c1 = 3424.0 / 4096.0
		c2 = (2413.0 / 4096.0) * 32.0
		c3 = (2392.0 / 4096.0) * 32.0
	)
	if !isFiniteF64(v) || v <= 0 {
		return 0
	}
	y := math.Pow(clampUnit(v), m1)
	return math.Pow((c1+c2*y)/(1.0+c3*y), m2)
}

func linearRec2020ToICtCp(r, g, b float64) (float64, float64, float64) {
	l := (1688.0*r + 2146.0*g + 262.0*b) / 4096.0
	m := (683.0*r + 2951.0*g + 462.0*b) / 4096.0
	s := (99.0*r + 309.0*g + 3688.0*b) / 4096.0
	lp := linearToPQST2084(l)
	mp := linearToPQST2084(m)
	sp := linearToPQST2084(s)
	return 0.5*lp + 0.5*mp,
		(6610.0*lp - 13613.0*mp + 7003.0*sp) / 4096.0,
		(17933.0*lp - 17390.0*mp - 543.0*sp) / 4096.0
}

func isFiniteF64(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func percentileF64(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := p * float64(len(sorted)-1)
	lo := int(math.Floor(idx))
	hi := lo + 1
	if hi >= len(sorted) {
		hi = len(sorted) - 1
	}
	frac := idx - float64(lo)
	return sorted[lo]*(1.0-frac) + sorted[hi]*frac
}
