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

// Se3Transform represents a rigid-body SE(3) pose with unit Hamilton
// quaternion rotation Rot [X, Y, Z, W] and translation Trans in meters (A11 / INV-13).
type Se3Transform struct {
	Rot   Quat
	Trans Vec3
}

// Se3Identity returns the identity SE(3) rigid-body transform.
func Se3Identity() Se3Transform {
	return Se3Transform{Rot: Quat{W: 1}}
}

// ToMat4 converts t into a column-major 4x4 homogeneous rigid-body matrix.
func (t Se3Transform) ToMat4() Mat4 {
	r := QuatToMat3(t.Rot)
	return Mat4{
		r[0], r[3], r[6], 0,
		r[1], r[4], r[7], 0,
		r[2], r[5], r[8], 0,
		t.Trans.X, t.Trans.Y, t.Trans.Z, 1,
	}
}

// Mul composes two rigid-body SE(3) transforms: (t * b)(p) = t(b(p)).
// Zero heap allocations. Fails closed to identity if either transform is non-finite.
func (t Se3Transform) Mul(b Se3Transform) Se3Transform {
	if !isFiniteSe3(t) || !isFiniteSe3(b) {
		return Se3Identity()
	}
	ar := QuatNormalize(t.Rot)
	br := QuatNormalize(b.Rot)
	rot := QuatNormalize(quatMul(ar, br))
	dt := QuatRotateVec(ar, b.Trans)
	return Se3Transform{
		Rot: rot,
		Trans: Vec3{
			X: t.Trans.X + dt.X,
			Y: t.Trans.Y + dt.Y,
			Z: t.Trans.Z + dt.Z,
		},
	}
}

// Inverse returns the rigid-body inverse t^-1 = (R^T, -R^T * Trans).
// Zero heap allocations. Fails closed to identity on non-finite input.
func (t Se3Transform) Inverse() Se3Transform {
	if !isFiniteSe3(t) {
		return Se3Identity()
	}
	r := QuatNormalize(t.Rot)
	rInv := Quat{X: -r.X, Y: -r.Y, Z: -r.Z, W: r.W}
	invT := QuatRotateVec(rInv, t.Trans)
	return Se3Transform{
		Rot:   rInv,
		Trans: Vec3{X: -invT.X, Y: -invT.Y, Z: -invT.Z},
	}
}

// Se3Exp maps an se(3) twist (rho, phi) onto an SE(3) rigid-body transform
// (Rot = Exp(phi), Trans = V(phi) * rho) using the exact SO(3) left Jacobian
// V(phi) with a small-angle Taylor series for ||phi||^2 < 1e-8 (A11 / INV-13).
// Zero heap allocations. Fails closed to identity on non-finite input.
func Se3Exp(rho, phi Vec3) Se3Transform {
	if !isFiniteVec3(rho) || !isFiniteVec3(phi) {
		return Se3Identity()
	}
	thetaSq := Dot(phi, phi)
	if !isFiniteFloat(thetaSq) {
		return Se3Identity()
	}
	var bCoeff, cCoeff float64
	if thetaSq < so3SmallAngleSq {
		t4 := thetaSq * thetaSq
		bCoeff = 0.5 - thetaSq/24.0 + t4/720.0
		cCoeff = 1.0/6.0 - thetaSq/120.0 + t4/5040.0
	} else {
		theta := math.Sqrt(thetaSq)
		sinT, cosT := math.Sincos(theta)
		bCoeff = (1.0 - cosT) / thetaSq
		cCoeff = (theta - sinT) / (thetaSq * theta)
	}
	phiCrossRho := Cross(phi, rho)
	phiCross2Rho := Cross(phi, phiCrossRho)
	return Se3Transform{
		Rot: So3ExpQuat(phi),
		Trans: Vec3{
			X: rho.X + bCoeff*phiCrossRho.X + cCoeff*phiCross2Rho.X,
			Y: rho.Y + bCoeff*phiCrossRho.Y + cCoeff*phiCross2Rho.Y,
			Z: rho.Z + bCoeff*phiCrossRho.Z + cCoeff*phiCross2Rho.Z,
		},
	}
}

// Se3Log maps an SE(3) rigid-body transform tf = (Rot, Trans) onto its
// shortest-geodesic se(3) twist (rho = V(phi)^-1 * Trans, phi = Log(Rot))
// using a small-angle Taylor series for ||phi||^2 < 1e-8 (A11 / INV-13).
// Zero heap allocations. Returns zero vectors on non-finite input.
func Se3Log(tf Se3Transform) (rho, phi Vec3) {
	if !isFiniteSe3(tf) {
		return Vec3{}, Vec3{}
	}
	phi = So3LogQuat(tf.Rot)
	thetaSq := Dot(phi, phi)
	var dCoeff float64
	if thetaSq < so3SmallAngleSq {
		t4 := thetaSq * thetaSq
		dCoeff = 1.0/12.0 + thetaSq/720.0 + t4/30240.0
	} else {
		theta := math.Sqrt(thetaSq)
		halfSin, halfCos := math.Sincos(0.5 * theta)
		dCoeff = (1.0 - 0.5*theta*(halfCos/halfSin)) / thetaSq
	}
	phiCrossT := Cross(phi, tf.Trans)
	phiCross2T := Cross(phi, phiCrossT)
	rho = Vec3{
		X: tf.Trans.X - 0.5*phiCrossT.X + dCoeff*phiCross2T.X,
		Y: tf.Trans.Y - 0.5*phiCrossT.Y + dCoeff*phiCross2T.Y,
		Z: tf.Trans.Z - 0.5*phiCrossT.Z + dCoeff*phiCross2T.Z,
	}
	return rho, phi
}

// Se3ExpRight applies a right (body-frame) SE(3) Lie perturbation:
// T' = T * Exp(rho, phi) (A11 / INV-13).
// Zero heap allocations. Fails closed to identity if tf is non-finite, or
// normalized tf if (rho, phi) is non-finite.
func Se3ExpRight(tf Se3Transform, rho, phi Vec3) Se3Transform {
	if !isFiniteSe3(tf) {
		return Se3Identity()
	}
	normTf := Se3Transform{Rot: QuatNormalize(tf.Rot), Trans: tf.Trans}
	if !isFiniteVec3(rho) || !isFiniteVec3(phi) {
		return normTf
	}
	return normTf.Mul(Se3Exp(rho, phi))
}

// Se3LogRight computes the right (body-frame) se(3) tangent twist (rho, phi)
// such that Se3ExpRight(from, rho, phi) == to: (rho, phi) = Log(from^-1 * to) (A11 / INV-13).
// Zero heap allocations. Returns zero vectors on non-finite input.
func Se3LogRight(from, to Se3Transform) (rho, phi Vec3) {
	if !isFiniteSe3(from) || !isFiniteSe3(to) {
		return Vec3{}, Vec3{}
	}
	return Se3Log(from.Inverse().Mul(to))
}

// Se3ExpWorld applies a left (world-frame) SE(3) Lie perturbation:
// T' = Exp(rhoWorld, phiWorld) * T (A11 / INV-13).
// Zero heap allocations. Fails closed to identity if tf is non-finite, or
// normalized tf if (rhoWorld, phiWorld) is non-finite.
func Se3ExpWorld(tf Se3Transform, rhoWorld, phiWorld Vec3) Se3Transform {
	if !isFiniteSe3(tf) {
		return Se3Identity()
	}
	normTf := Se3Transform{Rot: QuatNormalize(tf.Rot), Trans: tf.Trans}
	if !isFiniteVec3(rhoWorld) || !isFiniteVec3(phiWorld) {
		return normTf
	}
	return Se3Exp(rhoWorld, phiWorld).Mul(normTf)
}

// Se3LogWorld computes the left (world-frame) se(3) tangent twist (rhoWorld, phiWorld)
// such that Se3ExpWorld(from, rhoWorld, phiWorld) == to: (rhoWorld, phiWorld) = Log(to * from^-1)
// (A11 / INV-13). Zero heap allocations. Returns zero vectors on non-finite input.
func Se3LogWorld(from, to Se3Transform) (rhoWorld, phiWorld Vec3) {
	if !isFiniteSe3(from) || !isFiniteSe3(to) {
		return Vec3{}, Vec3{}
	}
	return Se3Log(to.Mul(from.Inverse()))
}

// DecodeBC5NormalSigned reconstructs a finite unit tangent-space normal from
// explicit SNORM two-channel BC5 components (x, y in [-1, 1]) by optionally
// flipping green (DirectX -Y -> OpenGL +Y) and clamping
// z = sqrt(max(0, 1 - x*x - y*y)) before safe normalization (A12 / CT-15 / INV-14).
// Zero heap allocations. Fails closed to canonical flat tangent normal (0, 0, 1)
// on non-finite inputs.
func DecodeBC5NormalSigned(x, y float64, flipGreen bool) Vec3 {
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

// DecodeBC5NormalUnorm unpacks a two-channel BC5_UNORM tangent-space normal
// sample (rUnorm, gUnorm in [0, 1]) via x = r*2 - 1, y = g*2 - 1, optionally
// flips green (DirectX -Y -> OpenGL +Y), clamps z = sqrt(max(0, 1 - x*x - y*y)),
// and safely normalizes to a finite unit vector (A12 / CT-15 / INV-14).
// Zero heap allocations. Fails closed to canonical flat tangent normal (0, 0, 1)
// on non-finite inputs.
func DecodeBC5NormalUnorm(rUnorm, gUnorm float64, flipGreen bool) Vec3 {
	if !isFiniteFloat(rUnorm) || !isFiniteFloat(gUnorm) {
		return Vec3{Z: 1}
	}
	return DecodeBC5NormalSigned(rUnorm*2.0-1.0, gUnorm*2.0-1.0, flipGreen)
}

// DecodeBC5NormalTangent reconstructs a finite unit tangent-space normal from
// signed two-channel BC5 components (x, y in [-1, 1]) by optionally flipping
// green (DirectX -Y -> OpenGL +Y) and clamping z = sqrt(max(0, 1 - x*x - y*y))
// before safe normalization (A12 / CT-15 / INV-14).
//
// Preserved for backward compatibility with signed [-1, 1]^2 callers; prefer
// DecodeBC5NormalSigned or DecodeBC5NormalUnorm at new call sites so the input
// domain (SNORM vs UNORM) is explicit.
func DecodeBC5NormalTangent(x, y float64, flipGreen bool) Vec3 {
	return DecodeBC5NormalSigned(x, y, flipGreen)
}

// ColmapW2CToCanonicalC2W converts COLMAP/OpenCV world-to-camera extrinsics
// (row-major rotation rW2C and translation tW2C) into a DervGen Canonical
// camera-to-world column-major Mat4 (PLAN-0425 A12 / CT-14), matching
// aether::coord::colmap_w2c_to_canonical_c2w.
//
// Inverts to OpenCV C2W first (R_c2w = R_w2c^T, C = -R_w2c^T * t_w2c) before
// applying the OpenCV->Canonical orthogonal basis similarity transform
// B * T_c2w * B^T where B = diag(1, -1, -1).
// Zero heap allocations. Fails closed to identity Mat4 on non-finite inputs.
func ColmapW2CToCanonicalC2W(rW2C Mat3, tW2C Vec3) Mat4 {
	return ColmapToCanonicalC2W(rW2C, tW2C, ExtrinsicsWorldToCamera)
}

// ColmapToCanonicalC2W converts COLMAP/OpenCV camera extrinsics (row-major
// rotation rIn and translation tIn) tagged with ExtrinsicsKind into a DervGen
// Canonical camera-to-world column-major Mat4 (PLAN-0425 A12 / CT-14).
//
// When kind is ExtrinsicsWorldToCamera (or empty), inverts to OpenCV C2W first
// (R_c2w = R_w2c^T, C = -R_w2c^T * t_w2c). When kind is ExtrinsicsCameraToWorld,
// uses (rIn, tIn) directly as OpenCV C2W before applying B * T_c2w * B^T with
// B = diag(1, -1, -1).
// Zero heap allocations. Fails closed to identity Mat4 on non-finite inputs.
func ColmapToCanonicalC2W(rIn Mat3, tIn Vec3, kind ExtrinsicsKind) Mat4 {
	if !isFiniteMat3(rIn) || !isFiniteVec3(tIn) {
		return mat4Identity()
	}
	if kind != "" && kind != ExtrinsicsWorldToCamera && kind != ExtrinsicsCameraToWorld {
		return mat4Identity()
	}
	rC2W := rIn
	camCenter := tIn
	if kind != ExtrinsicsCameraToWorld {
		rC2W = rIn.Transpose()
		rt := rC2W.MulVec3(tIn)
		camCenter = Vec3{X: -rt.X, Y: -rt.Y, Z: -rt.Z}
	}
	return Mat4{
		rC2W[0], -rC2W[3], -rC2W[6], 0,
		-rC2W[1], rC2W[4], rC2W[7], 0,
		-rC2W[2], rC2W[5], rC2W[8], 0,
		camCenter.X, -camCenter.Y, -camCenter.Z, 1,
	}
}

func isFiniteSe3(tf Se3Transform) bool {
	return isFiniteQuat(tf.Rot) && isFiniteVec3(tf.Trans)
}

func isFiniteMat3(m Mat3) bool {
	for i := range m {
		if !isFiniteFloat(m[i]) {
			return false
		}
	}
	return true
}

func mat4Identity() Mat4 {
	return Mat4{
		1, 0, 0, 0,
		0, 1, 0, 0,
		0, 0, 1, 0,
		0, 0, 0, 1,
	}
}
