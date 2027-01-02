package coord

import "math"

const (
	// so3SmallAngleRad is the A11 small-angle Taylor guard threshold (1e-4 rad).
	so3SmallAngleRad   = 1e-4
	so3SmallAngleSq    = so3SmallAngleRad * so3SmallAngleRad
	so3SmallSinHalfRad = 0.5 * so3SmallAngleRad
	so3SmallSinHalfSq  = so3SmallSinHalfRad * so3SmallSinHalfRad
)

// QuatMirrorYZ mirrors a Hamilton quaternion [X, Y, Z, W] across the canonical
// YZ plane (M = diag(-1, 1, 1)): (x, y, z, w) -> (x, -y, -z, w) (A10 / B4 / INV-12).
// Applying QuatMirrorYZ twice is an exact involution.
func QuatMirrorYZ(q QuatXYZW) QuatXYZW {
	return QuatXYZW{X: q.X, Y: -q.Y, Z: -q.Z, W: q.W}
}

// UnwrapQuatSequenceInPlace ensures hemisphere continuity across a quaternion
// trajectory in-place: for each i >= 1, if dot(seq[i-1], seq[i]) < 0 then
// seq[i] is negated so adjacent quaternions stay in the same hemisphere (A10 / B4 / INV-12).
// Zero heap allocations.
func UnwrapQuatSequenceInPlace(seq []QuatXYZW) {
	for i := 1; i < len(seq); i++ {
		prev := seq[i-1]
		cur := seq[i]
		if prev.X*cur.X+prev.Y*cur.Y+prev.Z*cur.Z+prev.W*cur.W < 0 {
			seq[i] = QuatXYZW{X: -cur.X, Y: -cur.Y, Z: -cur.Z, W: -cur.W}
		}
	}
}

// UnwrapQuatSequence returns a contiguous hemisphere-unwrapped copy of seq
// satisfying dot(out[i-1], out[i]) >= 0 for all i >= 1 without mutating seq
// (A10 / B4 / INV-12). Returns nil when seq is empty.
func UnwrapQuatSequence(seq []QuatXYZW) []QuatXYZW {
	if len(seq) == 0 {
		return nil
	}
	out := make([]QuatXYZW, len(seq))
	copy(out, seq)
	UnwrapQuatSequenceInPlace(out)
	return out
}

// So3ExpQuat maps an so(3) rotation vector phi (radians, axis * angle) onto a
// unit Hamilton quaternion [X, Y, Z, W] via the exponential map (A11 / INV-13).
// Uses a 2nd-order (plus 4th-order) Taylor guard for ||phi|| < 1e-4 rad so
// arbitrarily small angles never divide by zero or produce NaN/Inf.
// Fails closed to identity [0, 0, 0, 1] on non-finite input.
func So3ExpQuat(phi Vec3) QuatXYZW {
	if !isFiniteVec3(phi) {
		return QuatXYZW{W: 1}
	}
	thetaSq := Dot(phi, phi)
	if !isFiniteFloat(thetaSq) {
		return QuatXYZW{W: 1}
	}
	if thetaSq < so3SmallAngleSq {
		t4 := thetaSq * thetaSq
		halfSinc := 0.5 - thetaSq/48.0 + t4/3840.0
		w := 1.0 - thetaSq/8.0 + t4/384.0
		return QuatXYZW{
			X: phi.X * halfSinc,
			Y: phi.Y * halfSinc,
			Z: phi.Z * halfSinc,
			W: w,
		}
	}
	theta := math.Sqrt(thetaSq)
	halfSin, halfCos := math.Sincos(0.5 * theta)
	scale := halfSin / theta
	return QuatXYZW{
		X: phi.X * scale,
		Y: phi.Y * scale,
		Z: phi.Z * scale,
		W: halfCos,
	}
}

// So3LogQuat maps a Hamilton quaternion q [X, Y, Z, W] to its shortest-geodesic
// so(3) rotation vector phi (radians, ||phi|| in [0, pi]) via the logarithm map
// (A11 / INV-13). Canonicalizes double-cover to w >= 0 and uses a 2nd-order
// Taylor guard for ||phi|| < 1e-4 rad to prevent NaN/Inf near identity.
// Returns zero Vec3 on non-finite input.
func So3LogQuat(q QuatXYZW) Vec3 {
	if !isFiniteQuat(q) {
		return Vec3{}
	}
	uq := QuatNormalize(q)
	if uq.W < 0 {
		uq = QuatXYZW{X: -uq.X, Y: -uq.Y, Z: -uq.Z, W: -uq.W}
	}
	vSq := uq.X*uq.X + uq.Y*uq.Y + uq.Z*uq.Z
	if vSq < so3SmallSinHalfSq {
		// 2 * atan(v/w) / v = (2/w) * (1 - (v/w)^2/3 + (v/w)^4/5)
		invW := 1.0 / uq.W
		uSq := vSq * invW * invW
		scale := 2.0 * invW * (1.0 - uSq/3.0 + (uSq*uSq)/5.0)
		return Vec3{
			X: uq.X * scale,
			Y: uq.Y * scale,
			Z: uq.Z * scale,
		}
	}
	vNorm := math.Sqrt(vSq)
	scale := 2.0 * math.Atan2(vNorm, uq.W) / vNorm
	return Vec3{
		X: uq.X * scale,
		Y: uq.Y * scale,
		Z: uq.Z * scale,
	}
}

// So3ExpRight applies a right (body-frame) Lie perturbation to q:
// q' = normalize(q * Exp(phi)) (A11 / CT-14 / INV-13).
// Fails closed to identity [0, 0, 0, 1] when q is non-finite, or QuatNormalize(q)
// when phi is non-finite.
func So3ExpRight(q QuatXYZW, phi Vec3) QuatXYZW {
	if !isFiniteQuat(q) {
		return QuatXYZW{W: 1}
	}
	uq := QuatNormalize(q)
	if !isFiniteVec3(phi) {
		return uq
	}
	return QuatNormalize(quatMul(uq, So3ExpQuat(phi)))
}

// So3LogRight computes the right (body-frame) tangent vector phi such that
// So3ExpRight(qFrom, phi) == qTo: phi = Log(qFrom^-1 * qTo) (A11 / CT-14 / INV-13).
// Returns zero Vec3 on non-finite input.
func So3LogRight(qFrom, qTo QuatXYZW) Vec3 {
	if !isFiniteQuat(qFrom) || !isFiniteQuat(qTo) {
		return Vec3{}
	}
	a := QuatNormalize(qFrom)
	b := QuatNormalize(qTo)
	aConj := QuatXYZW{X: -a.X, Y: -a.Y, Z: -a.Z, W: a.W}
	return So3LogQuat(quatMul(aConj, b))
}

// So3ExpWorld applies a left (world-frame) Lie perturbation to q:
// q' = normalize(Exp(phiWorld) * q) (A11 / CT-14 / INV-13).
// Fails closed to identity [0, 0, 0, 1] when q is non-finite, or QuatNormalize(q)
// when phiWorld is non-finite.
func So3ExpWorld(q QuatXYZW, phiWorld Vec3) QuatXYZW {
	if !isFiniteQuat(q) {
		return QuatXYZW{W: 1}
	}
	uq := QuatNormalize(q)
	if !isFiniteVec3(phiWorld) {
		return uq
	}
	return QuatNormalize(quatMul(So3ExpQuat(phiWorld), uq))
}

// So3LogWorld computes the left (world-frame) tangent vector phiWorld such that
// So3ExpWorld(qFrom, phiWorld) == qTo: phiWorld = Log(qTo * qFrom^-1) (A11 / CT-14 / INV-13).
// Returns zero Vec3 on non-finite input.
func So3LogWorld(qFrom, qTo QuatXYZW) Vec3 {
	if !isFiniteQuat(qFrom) || !isFiniteQuat(qTo) {
		return Vec3{}
	}
	a := QuatNormalize(qFrom)
	b := QuatNormalize(qTo)
	aConj := QuatXYZW{X: -a.X, Y: -a.Y, Z: -a.Z, W: a.W}
	return So3LogQuat(quatMul(b, aConj))
}

// DecodeBC5NormalTangent reconstructs a finite unit tangent-space normal from
// signed two-channel BC5 components (x, y in [-1, 1]) by optionally flipping
// green (DirectX -Y -> OpenGL +Y) and clamping z = sqrt(max(0, 1 - x*x - y*y))
// before safe normalization (A12 / CT-15 / INV-14).
// Fails closed to canonical flat tangent normal (0, 0, 1) on non-finite inputs.
func DecodeBC5NormalTangent(x, y float64, flipGreen bool) Vec3 {
	if !isFiniteFloat(x) || !isFiniteFloat(y) {
		return Vec3{Z: 1}
	}
	ny := y
	if flipGreen {
		ny = -ny
	}
	lenSqXY := x*x + ny*ny
	if !isFiniteFloat(lenSqXY) {
		return Vec3{Z: 1}
	}
	z := math.Sqrt(math.Max(0.0, 1.0-lenSqXY))
	n := Normalize(Vec3{X: x, Y: ny, Z: z})
	if n == (Vec3{}) {
		return Vec3{Z: 1}
	}
	return n
}
