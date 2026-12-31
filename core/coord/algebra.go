package coord

import "math"

// EulerOrder identifies one of the 6 Tait-Bryan Euler rotation axis sequences.
type EulerOrder uint8

// Supported Tait-Bryan Euler rotation axis sequences.
const (
	EulerXYZ EulerOrder = iota
	EulerXZY
	EulerYXZ
	EulerYZX
	EulerZXY
	EulerZYX
)

// String returns the 3-character uppercase name of the Euler axis sequence.
func (o EulerOrder) String() string {
	switch o {
	case EulerXYZ:
		return "XYZ"
	case EulerXZY:
		return "XZY"
	case EulerYXZ:
		return "YXZ"
	case EulerYZX:
		return "YZX"
	case EulerZXY:
		return "ZXY"
	case EulerZYX:
		return "ZYX"
	default:
		return "Unknown"
	}
}

// EulerMode specifies whether Euler rotations are applied about rotating body
// axes (intrinsic) or fixed world axes (extrinsic).
type EulerMode uint8

// Supported Euler composition modes.
const (
	EulerIntrinsic EulerMode = iota
	EulerExtrinsic
)

// String returns "Intrinsic" or "Extrinsic".
func (m EulerMode) String() string {
	switch m {
	case EulerIntrinsic:
		return "Intrinsic"
	case EulerExtrinsic:
		return "Extrinsic"
	default:
		return "Unknown"
	}
}

// DegToRad converts an angle in degrees to radians.
func DegToRad(deg float64) float64 {
	return deg * (math.Pi / 180.0)
}

// RadToDeg converts an angle in radians to degrees.
func RadToDeg(rad float64) float64 {
	return rad * (180.0 / math.Pi)
}

// SafeAcos computes arccos(v) after clamping v to [-1, 1] so floating-point
// drift slightly outside [-1, 1] never produces NaN. Returns 0 for NaN input.
func SafeAcos(v float64) float64 {
	if math.IsNaN(v) {
		return 0
	}
	return math.Acos(clampUnit(v))
}

// QuatNormalize returns a unit-length Hamilton quaternion along q, or the
// identity quaternion [0, 0, 0, 1] if q has zero/near-zero norm or any
// non-finite component.
func QuatNormalize(q Quat) Quat {
	if !isFiniteQuat(q) {
		return Quat{W: 1}
	}
	lenSq := q.X*q.X + q.Y*q.Y + q.Z*q.Z + q.W*q.W
	if !isFiniteFloat(lenSq) || lenSq <= 1e-30 {
		return Quat{W: 1}
	}
	inv := 1.0 / math.Sqrt(lenSq)
	return Quat{
		X: q.X * inv,
		Y: q.Y * inv,
		Z: q.Z * inv,
		W: q.W * inv,
	}
}

// QuatToMat3 converts quaternion q to a row-major 3x3 rotation matrix.
// Non-unit or invalid quaternions are normalized safely via QuatNormalize.
func QuatToMat3(q Quat) Mat3 {
	uq := QuatNormalize(q)
	xx, yy, zz := uq.X*uq.X, uq.Y*uq.Y, uq.Z*uq.Z
	xy, xz, yz := uq.X*uq.Y, uq.X*uq.Z, uq.Y*uq.Z
	wx, wy, wz := uq.W*uq.X, uq.W*uq.Y, uq.W*uq.Z
	return Mat3{
		1.0 - 2.0*(yy+zz), 2.0 * (xy - wz), 2.0 * (xz + wy),
		2.0 * (xy + wz), 1.0 - 2.0*(xx+zz), 2.0 * (yz - wx),
		2.0 * (xz - wy), 2.0 * (yz + wx), 1.0 - 2.0*(xx+yy),
	}
}

// Mat3ToQuat converts a row-major 3x3 proper rotation matrix into a normalized
// Hamilton quaternion [X, Y, Z, W] using Shepperd's largest-diagonal method.
func Mat3ToQuat(m Mat3) Quat {
	fourXSqM1 := m[0] - m[4] - m[8]
	fourYSqM1 := m[4] - m[0] - m[8]
	fourZSqM1 := m[8] - m[0] - m[4]
	fourWSqM1 := m[0] + m[4] + m[8]

	biggestIdx := 0
	fourBiggestSqM1 := fourWSqM1
	if fourXSqM1 > fourBiggestSqM1 {
		fourBiggestSqM1 = fourXSqM1
		biggestIdx = 1
	}
	if fourYSqM1 > fourBiggestSqM1 {
		fourBiggestSqM1 = fourYSqM1
		biggestIdx = 2
	}
	if fourZSqM1 > fourBiggestSqM1 {
		fourBiggestSqM1 = fourZSqM1
		biggestIdx = 3
	}

	if !isFiniteFloat(fourBiggestSqM1) {
		return Quat{W: 1}
	}
	biggestVal := math.Sqrt(math.Max(0.0, fourBiggestSqM1+1.0)) * 0.5
	if biggestVal <= 1e-12 {
		return Quat{W: 1}
	}
	mult := 0.25 / biggestVal

	switch biggestIdx {
	case 0:
		return QuatNormalize(Quat{
			X: (m[7] - m[5]) * mult,
			Y: (m[2] - m[6]) * mult,
			Z: (m[3] - m[1]) * mult,
			W: biggestVal,
		})
	case 1:
		return QuatNormalize(Quat{
			X: biggestVal,
			Y: (m[3] + m[1]) * mult,
			Z: (m[2] + m[6]) * mult,
			W: (m[7] - m[5]) * mult,
		})
	case 2:
		return QuatNormalize(Quat{
			X: (m[3] + m[1]) * mult,
			Y: biggestVal,
			Z: (m[7] + m[5]) * mult,
			W: (m[2] - m[6]) * mult,
		})
	default:
		return QuatNormalize(Quat{
			X: (m[2] + m[6]) * mult,
			Y: (m[7] + m[5]) * mult,
			Z: biggestVal,
			W: (m[3] - m[1]) * mult,
		})
	}
}

// QuatRotateVec rotates v by quaternion q (q * v * q^-1).
func QuatRotateVec(q Quat, v Vec3) Vec3 {
	uq := QuatNormalize(q)
	qv := Vec3{X: uq.X, Y: uq.Y, Z: uq.Z}
	t := Cross(qv, v)
	t = Vec3{X: 2.0 * t.X, Y: 2.0 * t.Y, Z: 2.0 * t.Z}
	c := Cross(qv, t)
	return Vec3{
		X: v.X + uq.W*t.X + c.X,
		Y: v.Y + uq.W*t.Y + c.Y,
		Z: v.Z + uq.W*t.Z + c.Z,
	}
}

// QuatFromVectors constructs a unit quaternion rotating direction from onto to.
// Handles parallel, antiparallel (180-degree rotation with normalized orthogonal
// fallback axis and W == 0), zero, and non-finite inputs safely.
func QuatFromVectors(from, to Vec3) Quat {
	if !isFiniteVec3(from) || !isFiniteVec3(to) {
		return Quat{W: 1}
	}
	fLenSq := Dot(from, from)
	tLenSq := Dot(to, to)
	if !isFiniteFloat(fLenSq) || !isFiniteFloat(tLenSq) || fLenSq <= 1e-30 || tLenSq <= 1e-30 {
		return Quat{W: 1}
	}
	invF := 1.0 / math.Sqrt(fLenSq)
	invT := 1.0 / math.Sqrt(tLenSq)
	f := Vec3{X: from.X * invF, Y: from.Y * invF, Z: from.Z * invF}
	t := Vec3{X: to.X * invT, Y: to.Y * invT, Z: to.Z * invT}

	d := Dot(f, t)
	if d >= 1.0-1e-12 {
		return Quat{W: 1}
	}
	c := Cross(f, t)
	cLen := math.Sqrt(Dot(c, c))

	if d <= -1.0+1e-12 && cLen <= 1e-12 {
		axis := Cross(Vec3{X: 1}, f)
		if Dot(axis, axis) < 1e-12 {
			axis = Cross(Vec3{Y: 1}, f)
		}
		axis = Normalize(axis)
		return Quat{X: axis.X, Y: axis.Y, Z: axis.Z, W: 0}
	}

	halfAngle := 0.5 * math.Atan2(cLen, clampUnit(d))
	s := math.Sin(halfAngle) / cLen
	return QuatNormalize(Quat{
		X: c.X * s,
		Y: c.Y * s,
		Z: c.Z * s,
		W: math.Cos(halfAngle),
	})
}

// QuatSlerp performs shortest-arc spherical linear interpolation between q0 and q1.
// It negates q1 when dot(q0, q1) < 0, falls back to normalized lerp for nearly
// identical orientations, fails closed to identity [0, 0, 0, 1] on NaN, Inf,
// or zero-length quaternion inputs, and returns QuatNormalize(q0) on non-finite t
// (aligned with aether::quat_slerp and @dervgen/tecton-math quatSlerp, PLAN-0415 D1-06).
func QuatSlerp(q0, q1 Quat, t float64) Quat {
	if !isFiniteQuat(q0) || !isFiniteQuat(q1) {
		return Quat{W: 1}
	}
	lenSq0 := q0.X*q0.X + q0.Y*q0.Y + q0.Z*q0.Z + q0.W*q0.W
	lenSq1 := q1.X*q1.X + q1.Y*q1.Y + q1.Z*q1.Z + q1.W*q1.W
	if !isFiniteFloat(lenSq0) || !isFiniteFloat(lenSq1) || lenSq0 <= 1e-30 || lenSq1 <= 1e-30 {
		return Quat{W: 1}
	}
	inv0 := 1.0 / math.Sqrt(lenSq0)
	inv1 := 1.0 / math.Sqrt(lenSq1)
	a := Quat{X: q0.X * inv0, Y: q0.Y * inv0, Z: q0.Z * inv0, W: q0.W * inv0}
	b := Quat{X: q1.X * inv1, Y: q1.Y * inv1, Z: q1.Z * inv1, W: q1.W * inv1}
	if !isFiniteFloat(t) {
		return a
	}

	cosTheta := a.X*b.X + a.Y*b.Y + a.Z*b.Z + a.W*b.W
	if cosTheta < 0 {
		b = Quat{X: -b.X, Y: -b.Y, Z: -b.Z, W: -b.W}
		cosTheta = -cosTheta
	}
	if cosTheta > 1.0-1e-12 {
		return QuatNormalize(Quat{
			X: a.X + t*(b.X-a.X),
			Y: a.Y + t*(b.Y-a.Y),
			Z: a.Z + t*(b.Z-a.Z),
			W: a.W + t*(b.W-a.W),
		})
	}

	cosTheta = clampUnit(cosTheta)
	sinTheta := math.Sqrt(math.Max(0.0, 1.0-cosTheta*cosTheta))
	if sinTheta <= 1e-12 {
		return QuatNormalize(Quat{
			X: a.X + t*(b.X-a.X),
			Y: a.Y + t*(b.Y-a.Y),
			Z: a.Z + t*(b.Z-a.Z),
			W: a.W + t*(b.W-a.W),
		})
	}
	theta := math.Atan2(sinTheta, cosTheta)
	invSin := 1.0 / sinTheta
	wa := math.Sin((1.0-t)*theta) * invSin
	wb := math.Sin(t*theta) * invSin
	return QuatNormalize(Quat{
		X: wa*a.X + wb*b.X,
		Y: wa*a.Y + wb*b.Y,
		Z: wa*a.Z + wb*b.Z,
		W: wa*a.W + wb*b.W,
	})
}

// EulerToQuat converts Euler angles {X: rx, Y: ry, Z: rz} (radians) into a unit
// Hamilton quaternion [X, Y, Z, W] using explicit 6x2 (EulerOrder, EulerMode).
// Fails closed to identity [0, 0, 0, 1] on non-finite angles.
func EulerToQuat(angles Vec3, order EulerOrder, mode EulerMode) Quat {
	if !isFiniteVec3(angles) {
		return Quat{W: 1}
	}
	sx, cx := math.Sincos(angles.X * 0.5)
	sy, cy := math.Sincos(angles.Y * 0.5)
	sz, cz := math.Sincos(angles.Z * 0.5)
	qx := Quat{X: sx, W: cx}
	qy := Quat{Y: sy, W: cy}
	qz := Quat{Z: sz, W: cz}

	eff := order
	if mode == EulerExtrinsic {
		eff = reverseEulerOrder(order)
	}
	switch eff {
	case EulerXYZ:
		return quatMul(quatMul(qx, qy), qz)
	case EulerXZY:
		return quatMul(quatMul(qx, qz), qy)
	case EulerYXZ:
		return quatMul(quatMul(qy, qx), qz)
	case EulerYZX:
		return quatMul(quatMul(qy, qz), qx)
	case EulerZXY:
		return quatMul(quatMul(qz, qx), qy)
	case EulerZYX:
		return quatMul(quatMul(qz, qy), qx)
	default:
		return quatMul(quatMul(qy, qx), qz)
	}
}

// QuatToEuler extracts Euler angles {X: rx, Y: ry, Z: rz} (radians) from q for
// any explicit 6x2 (EulerOrder, EulerMode), matching aether::dquat_to_euler.
// At gimbal lock, the 3rd axis in effective intrinsic order is set to 0 while
// preserving rotation-matrix round-trip equivalence.
func QuatToEuler(q Quat, order EulerOrder, mode EulerMode) Vec3 {
	r := QuatToMat3(q)
	eff := order
	if mode == EulerExtrinsic {
		eff = reverseEulerOrder(order)
	}
	const lim = 1.0 - 1e-12
	const halfPi = math.Pi * 0.5

	switch eff {
	case EulerXYZ:
		s := clampUnit(r[2])
		if math.Abs(s) < lim {
			return Vec3{
				X: math.Atan2(-r[5], r[8]),
				Y: math.Asin(s),
				Z: math.Atan2(-r[1], r[0]),
			}
		}
		return Vec3{
			X: math.Atan2(r[7], r[4]),
			Y: math.Copysign(halfPi, s),
			Z: 0,
		}
	case EulerXZY:
		s := clampUnit(-r[1])
		if math.Abs(s) < lim {
			return Vec3{
				X: math.Atan2(r[7], r[4]),
				Y: math.Atan2(r[2], r[0]),
				Z: math.Asin(s),
			}
		}
		return Vec3{
			X: math.Atan2(-r[5], r[8]),
			Y: 0,
			Z: math.Copysign(halfPi, s),
		}
	case EulerYXZ:
		s := clampUnit(-r[5])
		if math.Abs(s) < lim {
			return Vec3{
				X: math.Asin(s),
				Y: math.Atan2(r[2], r[8]),
				Z: math.Atan2(r[3], r[4]),
			}
		}
		return Vec3{
			X: math.Copysign(halfPi, s),
			Y: math.Atan2(-r[6], r[0]),
			Z: 0,
		}
	case EulerYZX:
		s := clampUnit(r[3])
		if math.Abs(s) < lim {
			return Vec3{
				X: math.Atan2(-r[5], r[4]),
				Y: math.Atan2(-r[6], r[0]),
				Z: math.Asin(s),
			}
		}
		return Vec3{
			X: 0,
			Y: math.Atan2(r[2], r[8]),
			Z: math.Copysign(halfPi, s),
		}
	case EulerZXY:
		s := clampUnit(r[7])
		if math.Abs(s) < lim {
			return Vec3{
				X: math.Asin(s),
				Y: math.Atan2(-r[6], r[8]),
				Z: math.Atan2(-r[1], r[4]),
			}
		}
		return Vec3{
			X: math.Copysign(halfPi, s),
			Y: 0,
			Z: math.Atan2(r[3], r[0]),
		}
	case EulerZYX:
		s := clampUnit(-r[6])
		if math.Abs(s) < lim {
			return Vec3{
				X: math.Atan2(r[7], r[8]),
				Y: math.Asin(s),
				Z: math.Atan2(r[3], r[0]),
			}
		}
		return Vec3{
			X: 0,
			Y: math.Copysign(halfPi, s),
			Z: math.Atan2(-r[1], r[4]),
		}
	default:
		return Vec3{}
	}
}

// EulerYXZIntrinsicToQuat converts intrinsic Y-X'-Z” Euler angles {X: pitch, Y: yaw, Z: roll}
// (radians, R = Ry * Rx * Rz) into a unit quaternion [X, Y, Z, W].
func EulerYXZIntrinsicToQuat(angles Vec3) Quat {
	return EulerToQuat(angles, EulerYXZ, EulerIntrinsic)
}

// QuatToEulerYXZIntrinsic extracts intrinsic Y-X'-Z” Euler angles {X: pitch, Y: yaw, Z: roll}
// (radians) from q.
func QuatToEulerYXZIntrinsic(q Quat) Vec3 {
	return QuatToEuler(q, EulerYXZ, EulerIntrinsic)
}

// EulerXYZExtrinsicToQuat converts extrinsic X-Y-Z (intrinsic Z-Y'-X”) Euler angles
// {X: rx, Y: ry, Z: rz} (radians, R = Rz * Ry * Rx) into a unit quaternion [X, Y, Z, W].
func EulerXYZExtrinsicToQuat(angles Vec3) Quat {
	return EulerToQuat(angles, EulerXYZ, EulerExtrinsic)
}

// QuatToEulerXYZExtrinsic extracts extrinsic X-Y-Z (intrinsic Z-Y'-X”) Euler angles
// {X: rx, Y: ry, Z: rz} (radians) from q.
func QuatToEulerXYZExtrinsic(q Quat) Vec3 {
	return QuatToEuler(q, EulerXYZ, EulerExtrinsic)
}

// EulerXYZIntrinsicToQuat converts intrinsic X-Y'-Z” Euler angles {X: rx, Y: ry, Z: rz}
// (radians, R = Rx * Ry * Rz) into a unit quaternion [X, Y, Z, W].
func EulerXYZIntrinsicToQuat(angles Vec3) Quat {
	return EulerToQuat(angles, EulerXYZ, EulerIntrinsic)
}

// QuatToEulerXYZIntrinsic extracts intrinsic X-Y'-Z” Euler angles {X: rx, Y: ry, Z: rz}
// (radians) from q.
func QuatToEulerXYZIntrinsic(q Quat) Vec3 {
	return QuatToEuler(q, EulerXYZ, EulerIntrinsic)
}

// LookAtQuatXYZW computes the normalized world-orientation quaternion [X, Y, Z, W]
// for an object/camera at eye looking toward target in DervGen Canonical RH space
// (+X Right, +Y Up, -Z Forward).
//
// Zero heap allocations. Returns identity [0, 0, 0, 1] when eye == target or
// eye/target contain non-finite values, and picks a deterministic orthonormal
// right-handed basis when up is zero/non-finite or collinear with forward.
func LookAtQuatXYZW(eye, target, up Vec3) Quat {
	if !isFiniteVec3(eye) || !isFiniteVec3(target) {
		return Quat{W: 1}
	}
	diff := Vec3{X: target.X - eye.X, Y: target.Y - eye.Y, Z: target.Z - eye.Z}
	diffLenSq := Dot(diff, diff)
	if !isFiniteFloat(diffLenSq) || diffLenSq < 1e-24 {
		return Quat{W: 1}
	}
	invDiff := 1.0 / math.Sqrt(diffLenSq)
	forward := Vec3{X: diff.X * invDiff, Y: diff.Y * invDiff, Z: diff.Z * invDiff}

	upNorm := Vec3{Y: 1}
	if isFiniteVec3(up) {
		if upLenSq := Dot(up, up); isFiniteFloat(upLenSq) && upLenSq >= 1e-24 {
			invUp := 1.0 / math.Sqrt(upLenSq)
			upNorm = Vec3{X: up.X * invUp, Y: up.Y * invUp, Z: up.Z * invUp}
		}
	}

	rawRight := Cross(forward, upNorm)
	if Dot(rawRight, rawRight) < 1e-12 {
		safeUp := Vec3{X: 1}
		if math.Abs(forward.Z) < 0.9 {
			safeUp = Vec3{Z: -1}
		}
		rawRight = Cross(forward, safeUp)
	}
	right := Normalize(rawRight)
	camUp := Cross(right, forward)
	back := Vec3{X: -forward.X, Y: -forward.Y, Z: -forward.Z}

	rot := Mat3{
		right.X, camUp.X, back.X,
		right.Y, camUp.Y, back.Y,
		right.Z, camUp.Z, back.Z,
	}
	return Mat3ToQuat(rot)
}

// TransformYawToCanonical converts a horizontal yaw angle (radians) authored in
// external convention conv into DervGen Canonical RH +Y Up / -Z Forward yaw.
//
// It reconstructs the source horizontal facing direction from conv's (Forward, Up)
// axes, maps that direction across conv's BasisTransform, and extracts canonical
// yaw via atan2(-dx, -dz). Returns 0 if srcYawRad is non-finite or conv is invalid.
func TransformYawToCanonical(srcYawRad float64, conv Convention) float64 {
	if !isFiniteFloat(srcYawRad) {
		return 0
	}
	bt, err := NewBasisTransform(conv)
	if err != nil {
		return 0
	}
	upVec, _ := AxisVector(conv.Up)
	fwdVec, _ := AxisVector(conv.Forward)
	// Cross(upVec, fwdVec) points along -right (CCW) in RH systems and +right (CW) in LH systems,
	// matching the positive yaw direction of both right-handed and left-handed conventions.
	turnAxis := Cross(upVec, fwdVec)
	s, c := math.Sincos(srcYawRad)
	srcDir := Vec3{
		X: fwdVec.X*c + turnAxis.X*s,
		Y: fwdVec.Y*c + turnAxis.Y*s,
		Z: fwdVec.Z*c + turnAxis.Z*s,
	}
	canonDir := bt.ToCanonicalDirection(srcDir)
	return LookAtYawNegZ(canonDir.X, canonDir.Z)
}

// TransformYawFromCanonical converts a DervGen Canonical horizontal yaw angle
// (radians, CCW around +Y from -Z) into external convention conv's yaw angle.
// Returns 0 if canonYawRad is non-finite or conv is invalid.
func TransformYawFromCanonical(canonYawRad float64, conv Convention) float64 {
	if !isFiniteFloat(canonYawRad) {
		return 0
	}
	bt, err := NewBasisTransform(conv)
	if err != nil {
		return 0
	}
	upVec, _ := AxisVector(conv.Up)
	fwdVec, _ := AxisVector(conv.Forward)
	turnAxis := Cross(upVec, fwdVec)
	s, c := math.Sincos(canonYawRad)
	canonDir := Vec3{X: -s, Y: 0, Z: -c}
	srcDir := bt.FromCanonicalDirection(canonDir)
	return math.Atan2(Dot(srcDir, turnAxis), Dot(srcDir, fwdVec))
}

// NormalMat3 returns the reflection-safe 3x3 normal transformation matrix
// sign(det(m)) * cof(m) in row-major order, matching ALG-INV-01.
// Unlike adjugate/inverse-transpose, multiplying by sign(det(m)) keeps outward
// normals facing outward under negative-determinant reflections (det < 0).
// Returns the zero matrix if det(m) is singular or non-finite.
func NormalMat3(m Mat3) Mat3 {
	det := m.Det()
	if !isFiniteFloat(det) || math.Abs(det) <= 1e-30 {
		return Mat3{}
	}
	s := detSign(det)
	cof := m.Cofactor()
	return Mat3{
		cof[0] * s, cof[1] * s, cof[2] * s,
		cof[3] * s, cof[4] * s, cof[5] * s,
		cof[6] * s, cof[7] * s, cof[8] * s,
	}
}

// Mat4FromTRS builds a column-major 4x4 TRS matrix (T * R * S).
func Mat4FromTRS(translation Vec3, rotation Quat, scale Vec3) Mat4 {
	r := QuatToMat3(rotation)
	return Mat4{
		r[0] * scale.X, r[3] * scale.X, r[6] * scale.X, 0,
		r[1] * scale.Y, r[4] * scale.Y, r[7] * scale.Y, 0,
		r[2] * scale.Z, r[5] * scale.Z, r[8] * scale.Z, 0,
		translation.X, translation.Y, translation.Z, 1,
	}
}

// UpperMat3 extracts the upper-left 3x3 linear submatrix of column-major Mat4 m
// into row-major Mat3 order.
func (m Mat4) UpperMat3() Mat3 {
	return Mat3{
		m[0], m[4], m[8],
		m[1], m[5], m[9],
		m[2], m[6], m[10],
	}
}

// TransformPoint applies column-major affine matrix m to 3D point (p.X, p.Y, p.Z, 1).
func (m Mat4) TransformPoint(p Vec3) Vec3 {
	return Vec3{
		X: m[0]*p.X + m[4]*p.Y + m[8]*p.Z + m[12],
		Y: m[1]*p.X + m[5]*p.Y + m[9]*p.Z + m[13],
		Z: m[2]*p.X + m[6]*p.Y + m[10]*p.Z + m[14],
	}
}

func reverseEulerOrder(order EulerOrder) EulerOrder {
	switch order {
	case EulerXYZ:
		return EulerZYX
	case EulerXZY:
		return EulerYZX
	case EulerYXZ:
		return EulerZXY
	case EulerYZX:
		return EulerXZY
	case EulerZXY:
		return EulerYXZ
	case EulerZYX:
		return EulerXYZ
	default:
		return EulerYXZ
	}
}

func clampUnit(v float64) float64 {
	if v < -1.0 {
		return -1.0
	}
	if v > 1.0 {
		return 1.0
	}
	return v
}

func isFiniteFloat(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0)
}

func isFiniteVec3(v Vec3) bool {
	return isFiniteFloat(v.X) && isFiniteFloat(v.Y) && isFiniteFloat(v.Z)
}

func isFiniteQuat(q Quat) bool {
	return isFiniteFloat(q.X) && isFiniteFloat(q.Y) && isFiniteFloat(q.Z) && isFiniteFloat(q.W)
}
