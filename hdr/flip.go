package hdr

import (
	"fmt"
	"math"
	"runtime"
	"sort"
	"sync"
)

// DefaultFlipPPD is the canonical NVIDIA FLIP display resolution (67 pixels per degree,
// corresponding to a 0.7 m viewing distance on a 0.7 m wide 3840px display).
const DefaultFlipPPD float32 = 67.0

const (
	flipPi  float32 = float32(math.Pi)
	flipGqc float32 = 0.7
	flipGpc float32 = 0.4
	flipGpt float32 = 0.95
	flipGw  float32 = 0.082
	flipGqf float32 = 0.5

	flipIlluminantX    float32 = 0.950428545
	flipIlluminantY    float32 = 1.000000000
	flipIlluminantZ    float32 = 1.088900371
	flipInvIlluminantX float32 = 1.052156925
	flipInvIlluminantY float32 = 1.000000000
	flipInvIlluminantZ float32 = 0.918357670

	flipGaussA1x float32 = 1.0
	flipGaussB1x float32 = 0.0047
	flipGaussA1y float32 = 1.0
	flipGaussB1y float32 = 0.0053
	flipGaussA1z float32 = 34.1
	flipGaussB1z float32 = 0.04
	flipGaussA2z float32 = 13.5
	flipGaussB2z float32 = 0.025

	flipParallelThreshold = 128 * 256
)

// FlipResult stores full NVIDIA FLIP perceptual statistics and the per-pixel error map [0,1].
type FlipResult struct {
	ErrorMap            []float32
	Mean                float64
	Median              float64
	P75                 float64
	P95                 float64
	P99                 float64
	Max                 float64
	NonFinitePixelCount uint64
}

type yCxCz struct {
	y, cx, cz float32
}

type cieLab struct {
	l, a, b float32
}

// ComputeFLIP evaluates the full calibrated LDR NVIDIA FLIP perceptual difference metric
// (YCxCz CSF spatial filtering, Hunt-adjusted CIELAB HyAB color difference, and Gaussian
// derivative edge/point feature difference) in pure Go (CGO_ENABLED=0).
//
// refSRGB and testSRGB must be packed RGB float32 buffers of length width*height*3 in display sRGB [0,1].
func ComputeFLIP(refSRGB, testSRGB []float32, width, height int, ppd float32) (FlipResult, error) {
	if width <= 0 || height <= 0 {
		return FlipResult{}, fmt.Errorf("hdr: invalid FLIP dimensions %dx%d", width, height)
	}
	numPixels64 := uint64(width) * uint64(height)
	if numPixels64 > MaxImagePixels {
		return FlipResult{}, fmt.Errorf("hdr: FLIP pixel count %d exceeds limit", numPixels64)
	}
	numPixels := int(numPixels64)
	needLen := numPixels * 3
	if len(refSRGB) < needLen || len(testSRGB) < needLen {
		return FlipResult{}, fmt.Errorf("hdr: FLIP RGB buffer too short (%d, %d < %d)", len(refSRGB), len(testSRGB), needLen)
	}

	if math.IsNaN(float64(ppd)) || math.IsInf(float64(ppd), 0) || ppd <= 0 {
		ppd = DefaultFlipPPD
	} else {
		ppd = clampF32(ppd, 1e-2, 2048.0)
	}

	refY := make([]float32, numPixels)
	testY := make([]float32, numPixels)
	bufA := make([]float32, numPixels)
	bufB := make([]float32, numPixels)
	bufC := make([]float32, numPixels)
	bufD := make([]float32, numPixels)
	bufE := make([]float32, numPixels)
	bufF := make([]float32, numPixels)
	bufG := make([]float32, numPixels)
	bufH := make([]float32, numPixels)
	scratch := make([]float32, numPixels)

	var nonFiniteInput []uint8
	hasNonFinite := false
	for i := 0; i < numPixels; i++ {
		idx := i * 3
		rr, rg, rb := refSRGB[idx], refSRGB[idx+1], refSRGB[idx+2]
		tr, tg, tb := testSRGB[idx], testSRGB[idx+1], testSRGB[idx+2]
		if !isFiniteF32(rr) || !isFiniteF32(rg) || !isFiniteF32(rb) ||
			!isFiniteF32(tr) || !isFiniteF32(tg) || !isFiniteF32(tb) {
			if !hasNonFinite {
				hasNonFinite = true
				nonFiniteInput = make([]uint8, numPixels)
			}
			nonFiniteInput[i] = 1
			// Sanitize non-finite channels to 0 before CSF spatial convolution so a single
			// NaN pixel does not poison a ~41x41 neighborhood; nonFiniteInput[i]=1 still forces
			// this pixel's final FLIP error to 1.0 and increments NonFinitePixelCount.
			if !isFiniteF32(rr) {
				rr = 0
			}
			if !isFiniteF32(rg) {
				rg = 0
			}
			if !isFiniteF32(rb) {
				rb = 0
			}
			if !isFiniteF32(tr) {
				tr = 0
			}
			if !isFiniteF32(tg) {
				tg = 0
			}
			if !isFiniteF32(tb) {
				tb = 0
			}
		}

		rx, ry, rz := flipLinearRGBToXYZ(flipSRGBToLinear(rr), flipSRGBToLinear(rg), flipSRGBToLinear(rb))
		ref := flipXYZToYCxCz(rx, ry, rz)
		refY[i] = ref.y
		bufA[i] = ref.cx
		bufB[i] = ref.cz

		tx, ty, tz := flipLinearRGBToXYZ(flipSRGBToLinear(tr), flipSRGBToLinear(tg), flipSRGBToLinear(tb))
		tst := flipXYZToYCxCz(tx, ty, tz)
		testY[i] = tst.y
		bufC[i] = tst.cx
		bufD[i] = tst.cz
	}

	csfY, csfCx, csfCz1, csfCz2 := buildFlipSpatialFilters(ppd)
	convolveSeparableClamp(bufE, refY, width, height, csfY, scratch)
	convolveSeparableClamp(bufF, testY, width, height, csfY, scratch)
	convolveSeparableClamp(bufG, bufA, width, height, csfCx, scratch)
	convolveSeparableClamp(bufA, bufC, width, height, csfCx, scratch)

	convolveSeparableClamp(bufC, bufB, width, height, csfCz1, scratch)
	convolveSeparableClamp(bufH, bufB, width, height, csfCz2, scratch)
	for i := 0; i < numPixels; i++ {
		bufC[i] += bufH[i]
	}

	convolveSeparableClamp(bufB, bufD, width, height, csfCz1, scratch)
	convolveSeparableClamp(bufH, bufD, width, height, csfCz2, scratch)
	for i := 0; i < numPixels; i++ {
		bufB[i] += bufH[i]
	}

	cmax := flipMaxDistance()
	pccmax := flipGpc * cmax
	parallelForRange(numPixels, func(begin, end int) {
		for i := begin; i < end; i++ {
			refLab := flipYCxCzToHuntLab(yCxCz{y: bufE[i], cx: bufG[i], cz: bufC[i]})
			testLab := flipYCxCzToHuntLab(yCxCz{y: bufF[i], cx: bufA[i], cz: bufB[i]})
			bufD[i] = flipRemapColorDiff(flipHyABDistance(refLab, testLab), cmax, pccmax)
		}
	})

	featGauss, featDeriv1, featDeriv2 := buildFlipFeatureFilters(ppd)
	computeFlipFeatureMagnitudes(refY, bufB, bufC, bufA, bufE, width, height, featGauss, featDeriv1, featDeriv2, scratch)
	computeFlipFeatureMagnitudes(testY, bufF, bufG, bufA, bufE, width, height, featGauss, featDeriv1, featDeriv2, scratch)

	const invSqrt2 float32 = float32(1.0 / math.Sqrt2)
	parallelForRange(numPixels, func(begin, end int) {
		for i := begin; i < end; i++ {
			edgeDiff := absF32(bufB[i] - bufF[i])
			pointDiff := absF32(bufC[i] - bufG[i])
			m := edgeDiff
			if pointDiff > m {
				m = pointDiff
			}
			bufA[i] = powF32(invSqrt2*m, flipGqf)
		}
	})

	errorMap := make([]float32, numPixels)
	var totalErr float64
	var nonFiniteCount uint64
	for i := 0; i < numPixels; i++ {
		pxNonFinite := hasNonFinite && nonFiniteInput[i] != 0
		cd := bufD[i]
		fd := bufA[i]
		if !isFiniteF32(cd) {
			cd = 1.0
			pxNonFinite = true
		}
		if !isFiniteF32(fd) {
			fd = 1.0
			pxNonFinite = true
		}
		cd = clampF32(cd, 0.0, 1.0)
		fd = clampF32(fd, 0.0, 1.0)

		var val float32
		if pxNonFinite {
			val = 1.0
		} else {
			val = powF32(cd, 1.0-fd)
			if !isFiniteF32(val) {
				pxNonFinite = true
				val = 1.0
			}
		}
		if pxNonFinite {
			nonFiniteCount++
		}
		errorMap[i] = val
		totalErr += float64(val)
	}

	sorted := make([]float32, numPixels)
	copy(sorted, errorMap)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	return FlipResult{
		ErrorMap:            errorMap,
		Mean:                totalErr / float64(numPixels),
		Median:              float64(sorted[numPixels/2]),
		P75:                 float64(sorted[numPixels*75/100]),
		P95:                 float64(sorted[numPixels*95/100]),
		P99:                 float64(sorted[numPixels*99/100]),
		Max:                 float64(sorted[numPixels-1]),
		NonFinitePixelCount: nonFiniteCount,
	}, nil
}

func flipSRGBToLinear(c float32) float32 {
	if !isFiniteF32(c) {
		return c
	}
	if c <= 0 {
		return 0
	}
	if c <= 0.04045 {
		return c / 12.92
	}
	return float32(math.Pow((float64(c)+0.055)/1.055, 2.4))
}

func flipLinearRGBToXYZ(r, g, b float32) (x, y, z float32) {
	const (
		a11 float32 = 10135552.0 / 24577794.0
		a12 float32 = 8788810.0 / 24577794.0
		a13 float32 = 4435075.0 / 24577794.0
		a21 float32 = 2613072.0 / 12288897.0
		a22 float32 = 8788810.0 / 12288897.0
		a23 float32 = 887015.0 / 12288897.0
		a31 float32 = 1425312.0 / 73733382.0
		a32 float32 = 8788810.0 / 73733382.0
		a33 float32 = 70074185.0 / 73733382.0
	)
	return a11*r + a12*g + a13*b,
		a21*r + a22*g + a23*b,
		a31*r + a32*g + a33*b
}

func flipXYZToLinearRGB(x, y, z float32) (r, g, b float32) {
	const (
		a11 float32 = 3.241003275
		a12 float32 = -1.537398934
		a13 float32 = -0.498615861
		a21 float32 = -0.969224334
		a22 float32 = 1.875930071
		a23 float32 = 0.041554224
		a31 float32 = 0.055639423
		a32 float32 = -0.204011202
		a33 float32 = 1.057148933
	)
	return a11*x + a12*y + a13*z,
		a21*x + a22*y + a23*z,
		a31*x + a32*y + a33*z
}

func flipXYZToYCxCz(x, y, z float32) yCxCz {
	x *= flipInvIlluminantX
	y *= flipInvIlluminantY
	z *= flipInvIlluminantZ
	return yCxCz{
		y:  116.0*y - 16.0,
		cx: 500.0 * (x - y),
		cz: 200.0 * (y - z),
	}
}

func flipYCxCzToXYZ(v yCxCz) (x, y, z float32) {
	yy := (v.y + 16.0) / 116.0
	cx := v.cx / 500.0
	cz := v.cz / 200.0
	return (yy + cx) * flipIlluminantX, yy * flipIlluminantY, (yy - cz) * flipIlluminantZ
}

func flipXYZToCIELab(x, y, z float32) cieLab {
	const (
		delta       float32 = 6.0 / 29.0
		deltaSquare float32 = delta * delta
		deltaCube   float32 = delta * deltaSquare
		factor      float32 = 1.0 / (3.0 * deltaSquare)
		term        float32 = 4.0 / 29.0
	)
	x *= flipInvIlluminantX
	y *= flipInvIlluminantY
	z *= flipInvIlluminantZ

	f := func(v float32) float32 {
		if v > deltaCube {
			return float32(math.Cbrt(float64(v)))
		}
		return factor*v + term
	}
	fx, fy, fz := f(x), f(y), f(z)
	return cieLab{
		l: 116.0*fy - 16.0,
		a: 500.0 * (fx - fy),
		b: 200.0 * (fy - fz),
	}
}

func flipHunt(luma, chroma float32) float32 {
	return 0.01 * luma * chroma
}

func flipYCxCzToHuntLab(c yCxCz) cieLab {
	x, y, z := flipYCxCzToXYZ(c)
	lr, lg, lb := flipXYZToLinearRGB(x, y, z)
	lr = clampF32(lr, 0.0, 1.0)
	lg = clampF32(lg, 0.0, 1.0)
	lb = clampF32(lb, 0.0, 1.0)
	lx, ly, lz := flipLinearRGBToXYZ(lr, lg, lb)
	lab := flipXYZToCIELab(lx, ly, lz)
	lab.a = flipHunt(lab.l, lab.a)
	lab.b = flipHunt(lab.l, lab.b)
	return lab
}

func flipHyABDistance(a, b cieLab) float32 {
	dl := absF32(a.l - b.l)
	da := a.a - b.a
	db := a.b - b.b
	return dl + float32(math.Sqrt(float64(da*da+db*db)))
}

func flipMaxDistance() float32 {
	gx, gy, gz := flipLinearRGBToXYZ(0.0, 1.0, 0.0)
	green := flipXYZToCIELab(gx, gy, gz)
	bx, by, bz := flipLinearRGBToXYZ(0.0, 0.0, 1.0)
	blue := flipXYZToCIELab(bx, by, bz)
	greenHunt := cieLab{l: green.l, a: flipHunt(green.l, green.a), b: flipHunt(green.l, green.b)}
	blueHunt := cieLab{l: blue.l, a: flipHunt(blue.l, blue.a), b: flipHunt(blue.l, blue.b)}
	return powF32(flipHyABDistance(greenHunt, blueHunt), flipGqc)
}

func flipRemapColorDiff(colorDiff, cmax, pccmax float32) float32 {
	cd := powF32(colorDiff, flipGqc)
	if cd < pccmax {
		return cd * (flipGpt / pccmax)
	}
	return flipGpt + ((cd-pccmax)/(cmax-pccmax))*(1.0-flipGpt)
}

func flipGaussianAlt(x2, a, b float32) float32 {
	return a * float32(math.Sqrt(float64(flipPi/b))) * float32(math.Exp(float64(-(flipPi*flipPi*x2)/b)))
}

func flipGaussianSqrt(x2, a, b float32) float32 {
	amp := float32(math.Sqrt(float64(a) * math.Sqrt(float64(flipPi/b))))
	return amp * float32(math.Exp(float64(-(flipPi*flipPi*x2)/b)))
}

func buildFlipSpatialFilters(ppd float32) (y, cx, cz1, cz2 []float32) {
	maxScale := flipGaussB1z
	radius := int(math.Ceil(3.0 * math.Sqrt(float64(maxScale)/(2.0*math.Pi*math.Pi)) * float64(ppd)))
	width := 2*radius + 1

	y = make([]float32, width)
	cx = make([]float32, width)
	cz1 = make([]float32, width)
	cz2 = make([]float32, width)

	deltaX := float32(1.0) / ppd
	var sumY, sumCx, sumCz1, sumCz2 float32
	for i := 0; i < width; i++ {
		ix := float32(i-radius) * deltaX
		ix2 := ix * ix
		gy := flipGaussianAlt(ix2, flipGaussA1x, flipGaussB1x)
		gcx := flipGaussianAlt(ix2, flipGaussA1y, flipGaussB1y)
		gcz1 := flipGaussianSqrt(ix2, flipGaussA1z, flipGaussB1z)
		gcz2 := flipGaussianSqrt(ix2, flipGaussA2z, flipGaussB2z)

		y[i] = gy
		cx[i] = gcx
		cz1[i] = gcz1
		cz2[i] = gcz2

		sumY += gy
		sumCx += gcx
		sumCz1 += gcz1
		sumCz2 += gcz2
	}

	normCz := float32(1.0 / math.Sqrt(float64(sumCz1*sumCz1+sumCz2*sumCz2)))
	for i := 0; i < width; i++ {
		y[i] /= sumY
		cx[i] /= sumCx
		cz1[i] *= normCz
		cz2[i] *= normCz
	}
	return y, cx, cz1, cz2
}

func buildFlipFeatureFilters(ppd float32) (gaussian, deriv1, deriv2 []float32) {
	stdDev := 0.5 * flipGw * ppd
	radius := int(math.Ceil(3.0 * float64(stdDev)))
	width := 2*radius + 1

	gaussian = make([]float32, width)
	deriv1 = make([]float32, width)
	deriv2 = make([]float32, width)

	var sumG, sumDGPos, sumDGNeg, sumDDGPos, sumDDGNeg float32
	for i := 0; i < width; i++ {
		xx := float32(i - radius)
		g := float32(math.Exp(float64(-(xx * xx) / (2.0 * stdDev * stdDev))))
		sumG += g

		dg := -xx * g
		if dg > 0 {
			sumDGPos += dg
		} else {
			sumDGNeg -= dg
		}

		ddg := (xx*xx/(stdDev*stdDev) - 1.0) * g
		if ddg > 0 {
			sumDDGPos += ddg
		} else {
			sumDDGNeg -= ddg
		}

		gaussian[i] = g
		deriv1[i] = dg
		deriv2[i] = ddg
	}

	for i := 0; i < width; i++ {
		gaussian[i] /= sumG
		dgDiv := sumDGNeg
		if deriv1[i] > 0 {
			dgDiv = sumDGPos
		}
		if dgDiv > 0 {
			deriv1[i] /= dgDiv
		} else {
			deriv1[i] = 0
		}

		ddgDiv := sumDDGNeg
		if deriv2[i] > 0 {
			ddgDiv = sumDDGPos
		}
		if ddgDiv > 0 {
			deriv2[i] /= ddgDiv
		} else {
			deriv2[i] = 0
		}
	}
	return gaussian, deriv1, deriv2
}

func computeFlipFeatureMagnitudes(
	luminance, edgeOut, pointOut, prepLum, work []float32,
	width, height int,
	gaussian, deriv1, deriv2, scratch []float32,
) {
	numPixels := width * height
	const (
		oneOver116     float32 = 1.0 / 116.0
		sixteenOver116 float32 = 16.0 / 116.0
	)
	for i := 0; i < numPixels; i++ {
		prepLum[i] = luminance[i]*oneOver116 + sixteenOver116
	}

	combinePair := func(primary, secondary []float32) {
		parallelForRange(numPixels, func(begin, end int) {
			for i := begin; i < end; i++ {
				px := primary[i]
				py := secondary[i]
				mag := float32(math.Sqrt(float64(px*px + py*py)))
				if !isFiniteF32(mag) && isFiniteF32(px) && isFiniteF32(py) {
					mag = float32(math.Hypot(float64(px), float64(py)))
				}
				primary[i] = mag
			}
		})
	}

	convolveAsymmetricClamp(edgeOut, prepLum, width, height, deriv1, gaussian, scratch)
	convolveAsymmetricClamp(work, prepLum, width, height, gaussian, deriv1, scratch)
	combinePair(edgeOut, work)

	convolveAsymmetricClamp(pointOut, prepLum, width, height, deriv2, gaussian, scratch)
	convolveAsymmetricClamp(work, prepLum, width, height, gaussian, deriv2, scratch)
	combinePair(pointOut, work)
}

func convolveSeparableClamp(dst, src []float32, width, height int, kernel, scratch []float32) {
	convolveAsymmetricClamp(dst, src, width, height, kernel, kernel, scratch)
}

func convolveAsymmetricClamp(dst, src []float32, width, height int, hKernel, vKernel, scratch []float32) {
	hSize := len(hKernel)
	hHalf := hSize / 2
	vSize := len(vKernel)
	vHalf := vSize / 2

	parallelForRows(height, width*height, func(yBegin, yEnd int) {
		for y := yBegin; y < yEnd; y++ {
			rowOff := y * width
			srcRow := src[rowOff : rowOff+width]
			dstRow := scratch[rowOff : rowOff+width]
			for x := 0; x < width; x++ {
				var sum float64
				base := x - hHalf
				if base >= 0 && base+hSize <= width {
					for k := 0; k < hSize; k++ {
						sum += float64(srcRow[base+k]) * float64(hKernel[k])
					}
				} else {
					for k := 0; k < hSize; k++ {
						sx := base + k
						if sx < 0 {
							sx = 0
						} else if sx >= width {
							sx = width - 1
						}
						sum += float64(srcRow[sx]) * float64(hKernel[k])
					}
				}
				dstRow[x] = float32(sum)
			}
		}
	})

	parallelForRows(height, width*height, func(yBegin, yEnd int) {
		for y := yBegin; y < yEnd; y++ {
			dstRow := dst[y*width : (y+1)*width]
			for x := 0; x < width; x++ {
				var sum float64
				base := y - vHalf
				if base >= 0 && base+vSize <= height {
					for k := 0; k < vSize; k++ {
						sum += float64(scratch[(base+k)*width+x]) * float64(vKernel[k])
					}
				} else {
					for k := 0; k < vSize; k++ {
						sy := base + k
						if sy < 0 {
							sy = 0
						} else if sy >= height {
							sy = height - 1
						}
						sum += float64(scratch[sy*width+x]) * float64(vKernel[k])
					}
				}
				dstRow[x] = float32(sum)
			}
		}
	})
}

func parallelForRows(height, numPixels int, fn func(yBegin, yEnd int)) {
	workers := runtime.GOMAXPROCS(0)
	if numPixels < flipParallelThreshold || workers <= 1 || height < 2 {
		fn(0, height)
		return
	}
	if workers > height {
		workers = height
	}
	var wg sync.WaitGroup
	wg.Add(workers)
	chunk := (height + workers - 1) / workers
	for w := 0; w < workers; w++ {
		y0 := w * chunk
		y1 := y0 + chunk
		if y0 >= height {
			wg.Done()
			continue
		}
		if y1 > height {
			y1 = height
		}
		go func(b, e int) {
			defer wg.Done()
			fn(b, e)
		}(y0, y1)
	}
	wg.Wait()
}

func parallelForRange(n int, fn func(begin, end int)) {
	workers := runtime.GOMAXPROCS(0)
	if n < flipParallelThreshold || workers <= 1 {
		fn(0, n)
		return
	}
	if workers > n {
		workers = n
	}
	var wg sync.WaitGroup
	wg.Add(workers)
	chunk := (n + workers - 1) / workers
	for w := 0; w < workers; w++ {
		b := w * chunk
		e := b + chunk
		if b >= n {
			wg.Done()
			continue
		}
		if e > n {
			e = n
		}
		go func(start, stop int) {
			defer wg.Done()
			fn(start, stop)
		}(b, e)
	}
	wg.Wait()
}

func isFiniteF32(v float32) bool {
	f := float64(v)
	return !math.IsNaN(f) && !math.IsInf(f, 0)
}

func clampF32(v, lo, hi float32) float32 {
	if math.IsNaN(float64(v)) {
		return lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func absF32(v float32) float32 {
	if v < 0 {
		return -v
	}
	return v
}

func powF32(base, exp float32) float32 {
	return float32(math.Pow(float64(base), float64(exp)))
}
