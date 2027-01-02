package coord

import (
	"fmt"
	"math"
)

// Vec3 is a double-precision 3D vector.
type Vec3 struct {
	X, Y, Z float64
}

// Vec4 is a double-precision 4D vector (for example, MikkTSpace tangent XYZW).
type Vec4 struct {
	X, Y, Z, W float64
}

// Quat is a double-precision Hamilton quaternion in canonical wire layout [X, Y, Z, W].
type Quat struct {
	X, Y, Z, W float64
}

// QuatXYZW is a type alias for Quat emphasizing canonical [X, Y, Z, W] wire layout.
type QuatXYZW = Quat

// Mat3 is a double-precision 3x3 matrix stored in row-major order: m[row*3 + col].
type Mat3 [9]float64

// Mat4 is a double-precision 4x4 matrix stored in column-major order: m[col*4 + row].
type Mat4 [16]float64

// MeshBuffers holds optional mutable geometry slices for atomic boundary conversion.
// Positions and Indices are transformed together with Normals, Tangents, and UVs so
// reflective transforms (Det < 0) cannot update vertices without flipping winding and tangent.w.
type MeshBuffers struct {
	Positions []Vec3
	Normals   []Vec3
	Tangents  []Vec4
	UVs       [][2]float64
	Indices   []uint32
}

// BasisTransform is a pure-function, invertible orthogonal basis and unit-scale
// converter between a source Convention and DervGen's Canonical space.
type BasisTransform struct {
	ExtrinsicsKind     ExtrinsicsKind
	ToCanonicalBasis   Mat3
	FromCanonicalBasis Mat3
	Det                float64
	MetersPerUnit      float64
	InvMetersPerUnit   float64
	FlipsWinding       bool
	FlipsUvV           bool
	FlipsTangentW      bool
	FlipsNormalG       bool
}

// Dot returns the dot product a · b.
func Dot(a, b Vec3) float64 {
	return a.X*b.X + a.Y*b.Y + a.Z*b.Z
}

// Cross returns the right-handed cross product a × b.
func Cross(a, b Vec3) Vec3 {
	return Vec3{
		X: a.Y*b.Z - a.Z*b.Y,
		Y: a.Z*b.X - a.X*b.Z,
		Z: a.X*b.Y - a.Y*b.X,
	}
}

// Normalize returns the unit vector along v, or the zero vector if v has zero
// length or contains non-finite components.
func Normalize(v Vec3) Vec3 {
	length := math.Sqrt(v.X*v.X + v.Y*v.Y + v.Z*v.Z)
	if length == 0 || math.IsNaN(length) || math.IsInf(length, 0) {
		return Vec3{}
	}
	inv := 1.0 / length
	return Vec3{X: v.X * inv, Y: v.Y * inv, Z: v.Z * inv}
}

// Det3 returns the determinant of the 3×3 matrix with columns [right, up, back].
// For a right-handed basis where back = -forward, Det3 == +1.
func Det3(right, up, back Vec3) float64 {
	return Dot(right, Cross(up, back))
}

// MulVec3 multiplies row-major 3x3 matrix m by column vector v (m * v).
func (m Mat3) MulVec3(v Vec3) Vec3 {
	return Vec3{
		X: m[0]*v.X + m[1]*v.Y + m[2]*v.Z,
		Y: m[3]*v.X + m[4]*v.Y + m[5]*v.Z,
		Z: m[6]*v.X + m[7]*v.Y + m[8]*v.Z,
	}
}

// Transpose returns the transpose m^T.
func (m Mat3) Transpose() Mat3 {
	return Mat3{
		m[0], m[3], m[6],
		m[1], m[4], m[7],
		m[2], m[5], m[8],
	}
}

// Det returns the determinant of 3x3 matrix m.
func (m Mat3) Det() float64 {
	return m[0]*(m[4]*m[8]-m[5]*m[7]) -
		m[1]*(m[3]*m[8]-m[5]*m[6]) +
		m[2]*(m[3]*m[7]-m[4]*m[6])
}

// Cofactor returns the cofactor matrix cof(m) such that cof(m) = det(m) * m^-T.
func (m Mat3) Cofactor() Mat3 {
	return Mat3{
		m[4]*m[8] - m[5]*m[7], -(m[3]*m[8] - m[5]*m[6]), m[3]*m[7] - m[4]*m[6],
		-(m[1]*m[8] - m[2]*m[7]), m[0]*m[8] - m[2]*m[6], -(m[0]*m[7] - m[1]*m[6]),
		m[1]*m[5] - m[2]*m[4], -(m[0]*m[5] - m[2]*m[3]), m[0]*m[4] - m[1]*m[3],
	}
}

// Mul multiplies two column-major 4x4 matrices (a * b).
func (a Mat4) Mul(b Mat4) Mat4 {
	var out Mat4
	for col := range 4 {
		b0 := b[col*4+0]
		b1 := b[col*4+1]
		b2 := b[col*4+2]
		b3 := b[col*4+3]
		out[col*4+0] = a[0]*b0 + a[4]*b1 + a[8]*b2 + a[12]*b3
		out[col*4+1] = a[1]*b0 + a[5]*b1 + a[9]*b2 + a[13]*b3
		out[col*4+2] = a[2]*b0 + a[6]*b1 + a[10]*b2 + a[14]*b3
		out[col*4+3] = a[3]*b0 + a[7]*b1 + a[11]*b2 + a[15]*b3
	}
	return out
}

// NewBasisTransform constructs an invertible BasisTransform mapping between c and
// DervGen's Canonical space.
func NewBasisTransform(c Convention) (BasisTransform, error) {
	if err := c.Validate(); err != nil {
		return BasisTransform{}, err
	}
	upVec, _ := AxisVector(c.Up)
	fwdVec, _ := AxisVector(c.Forward)
	backVec := Vec3{X: -fwdVec.X, Y: -fwdVec.Y, Z: -fwdVec.Z}

	var rightVec Vec3
	if c.Handedness == HandednessLeft {
		rightVec = Cross(upVec, fwdVec)
	} else {
		rightVec = Cross(fwdVec, upVec)
	}

	toBasis := Mat3{
		rightVec.X, rightVec.Y, rightVec.Z,
		upVec.X, upVec.Y, upVec.Z,
		backVec.X, backVec.Y, backVec.Z,
	}
	fromBasis := toBasis.Transpose()
	det := toBasis.Det()

	isReflected := det < 0
	naturalFrontFace := FrontFaceCCW
	if c.Handedness == HandednessLeft {
		naturalFrontFace = FrontFaceCW
	}
	frontFace := c.FrontFace
	if frontFace == "" {
		frontFace = naturalFrontFace
	}
	flipsWinding := isReflected != (frontFace != naturalFrontFace)
	flipsUvV := c.UvOrigin == UvOriginBottomLeft
	flipsTangentW := isReflected != flipsUvV
	flipsNormalG := c.NormalMapY == NormalMapYDirectXMinusY

	extKind := c.ExtrinsicsKind
	if extKind == "" {
		extKind = ExtrinsicsCameraToWorld
	}

	return BasisTransform{
		ExtrinsicsKind:     extKind,
		ToCanonicalBasis:   toBasis,
		FromCanonicalBasis: fromBasis,
		Det:                det,
		MetersPerUnit:      c.MetersPerUnit,
		InvMetersPerUnit:   1.0 / c.MetersPerUnit,
		FlipsWinding:       flipsWinding,
		FlipsUvV:           flipsUvV,
		FlipsTangentW:      flipsTangentW,
		FlipsNormalG:       flipsNormalG,
	}, nil
}

// NewBasisTransformForPreset constructs the BasisTransform for a built-in Preset.
func NewBasisTransformForPreset(preset Preset) (BasisTransform, error) {
	c, err := PresetConvention(preset)
	if err != nil {
		return BasisTransform{}, err
	}
	return NewBasisTransform(c)
}

// WithCoordSystem runs fn inside an explicit boundary coordinate scope bound to preset
// without storing any global mutable state.
func WithCoordSystem(preset Preset, fn func(bt BasisTransform) error) error {
	if fn == nil {
		return ErrNilCallback
	}
	bt, err := NewBasisTransformForPreset(preset)
	if err != nil {
		return err
	}
	return fn(bt)
}

// WithConvention runs fn inside an explicit boundary coordinate scope bound to c
// without storing any global mutable state.
func WithConvention(c Convention, fn func(bt BasisTransform) error) error {
	if fn == nil {
		return ErrNilCallback
	}
	bt, err := NewBasisTransform(c)
	if err != nil {
		return err
	}
	return fn(bt)
}

// ToCanonicalPoint transforms a position from source coordinates into Canonical meters:
// p_can = meters_per_unit * (B * p_src).
func (bt BasisTransform) ToCanonicalPoint(p Vec3) Vec3 {
	d := bt.ToCanonicalBasis.MulVec3(p)
	s := bt.MetersPerUnit
	return Vec3{X: d.X * s, Y: d.Y * s, Z: d.Z * s}
}

// FromCanonicalPoint transforms a Canonical meter position into source coordinates:
// p_src = (B^T * p_can) / meters_per_unit.
func (bt BasisTransform) FromCanonicalPoint(p Vec3) Vec3 {
	d := bt.FromCanonicalBasis.MulVec3(p)
	inv := bt.InvMetersPerUnit
	return Vec3{X: d.X * inv, Y: d.Y * inv, Z: d.Z * inv}
}

// ToCanonicalDirection transforms a unitless direction from source to Canonical space: d' = B * d.
func (bt BasisTransform) ToCanonicalDirection(d Vec3) Vec3 {
	return bt.ToCanonicalBasis.MulVec3(d)
}

// FromCanonicalDirection transforms a unitless direction from Canonical to source space: d' = B^T * d.
func (bt BasisTransform) FromCanonicalDirection(d Vec3) Vec3 {
	return bt.FromCanonicalBasis.MulVec3(d)
}

// ToCanonicalNormal transforms a surface normal across the orthogonal basis B: n' = B * n.
// For orthogonal matrices, sign(det(B)) * cof(B) == B (never multiply by det(B)).
func (bt BasisTransform) ToCanonicalNormal(n Vec3) Vec3 {
	return bt.ToCanonicalBasis.MulVec3(n)
}

// FromCanonicalNormal transforms a surface normal from Canonical to source space: n' = B^T * n.
func (bt BasisTransform) FromCanonicalNormal(n Vec3) Vec3 {
	return bt.FromCanonicalBasis.MulVec3(n)
}

// ToCanonicalTangent transforms a 4D MikkTSpace tangent (XYZW) from source to Canonical space:
// xyz' = B * xyz, w' = w * sign(det(B)) * (flipsUvV ? -1 : +1).
func (bt BasisTransform) ToCanonicalTangent(t Vec4) Vec4 {
	v := bt.ToCanonicalBasis.MulVec3(Vec3{X: t.X, Y: t.Y, Z: t.Z})
	w := t.W
	if bt.FlipsTangentW {
		w = -w
	}
	return Vec4{X: v.X, Y: v.Y, Z: v.Z, W: w}
}

// FromCanonicalTangent transforms a 4D MikkTSpace tangent (XYZW) from Canonical to source space.
func (bt BasisTransform) FromCanonicalTangent(t Vec4) Vec4 {
	v := bt.FromCanonicalBasis.MulVec3(Vec3{X: t.X, Y: t.Y, Z: t.Z})
	w := t.W
	if bt.FlipsTangentW {
		w = -w
	}
	return Vec4{X: v.X, Y: v.Y, Z: v.Z, W: w}
}

// ToCanonicalQuaternionXYZW transforms a Hamilton quaternion (or unnormalized CubicSpline
// quaternion derivative dq/dt) in XYZW layout from source to Canonical space:
// v' = sign(det(B)) * (B * v), w' = w. Preserves negative hemisphere (w < 0) without renormalizing.
func (bt BasisTransform) ToCanonicalQuaternionXYZW(q Quat) Quat {
	v := bt.ToCanonicalBasis.MulVec3(Vec3{X: q.X, Y: q.Y, Z: q.Z})
	s := detSign(bt.Det)
	return Quat{X: v.X * s, Y: v.Y * s, Z: v.Z * s, W: q.W}
}

// FromCanonicalQuaternionXYZW transforms a Hamilton quaternion (or CubicSpline derivative)
// in XYZW layout from Canonical to source space: v' = sign(det(B)) * (B^T * v), w' = w.
func (bt BasisTransform) FromCanonicalQuaternionXYZW(q Quat) Quat {
	v := bt.FromCanonicalBasis.MulVec3(Vec3{X: q.X, Y: q.Y, Z: q.Z})
	s := detSign(bt.Det)
	return Quat{X: v.X * s, Y: v.Y * s, Z: v.Z * s, W: q.W}
}

// ToCanonicalUV converts texture coordinates into Canonical Top-Left UV space.
func (bt BasisTransform) ToCanonicalUV(u, v float64) (float64, float64) {
	if bt.FlipsUvV {
		return u, 1.0 - v
	}
	return u, v
}

// FromCanonicalUV converts Canonical Top-Left UV coordinates into source UV space.
func (bt BasisTransform) FromCanonicalUV(u, v float64) (float64, float64) {
	if bt.FlipsUvV {
		return u, 1.0 - v
	}
	return u, v
}

// ToCanonicalNormalMapG converts a normal-map green channel sample [0, 1] into OpenGL +Y convention.
func (bt BasisTransform) ToCanonicalNormalMapG(g float64) float64 {
	if bt.FlipsNormalG {
		return 1.0 - g
	}
	return g
}

// FromCanonicalNormalMapG converts an OpenGL +Y normal-map green channel sample [0, 1] into source convention.
func (bt BasisTransform) FromCanonicalNormalMapG(g float64) float64 {
	if bt.FlipsNormalG {
		return 1.0 - g
	}
	return g
}

// ToCanonicalMat4 applies the similarity transform M' = (S*B) * M * (S*B)^-1 to a column-major 4x4 matrix.
func (bt BasisTransform) ToCanonicalMat4(m Mat4) Mat4 {
	sb, sbInv := bt.scaleBasisMat4()
	return sb.Mul(m).Mul(sbInv)
}

// FromCanonicalMat4 applies the inverse similarity transform M' = (S*B)^-1 * M * (S*B) to a column-major 4x4 matrix.
func (bt BasisTransform) FromCanonicalMat4(m Mat4) Mat4 {
	sb, sbInv := bt.scaleBasisMat4()
	return sbInv.Mul(m).Mul(sb)
}

func (bt BasisTransform) scaleBasisMat4() (Mat4, Mat4) {
	b := bt.ToCanonicalBasis
	s := bt.MetersPerUnit
	inv := bt.InvMetersPerUnit
	sb := Mat4{
		b[0] * s, b[3] * s, b[6] * s, 0,
		b[1] * s, b[4] * s, b[7] * s, 0,
		b[2] * s, b[5] * s, b[8] * s, 0,
		0, 0, 0, 1,
	}
	sbInv := Mat4{
		b[0] * inv, b[1] * inv, b[2] * inv, 0,
		b[3] * inv, b[4] * inv, b[5] * inv, 0,
		b[6] * inv, b[7] * inv, b[8] * inv, 0,
		0, 0, 0, 1,
	}
	return sb, sbInv
}

// TransformPoint transforms point p from bt's source space to Canonical meters.
func TransformPoint(bt BasisTransform, p Vec3) Vec3 {
	return bt.ToCanonicalPoint(p)
}

// TransformDirection transforms direction d from bt's source space to Canonical space.
func TransformDirection(bt BasisTransform, d Vec3) Vec3 {
	return bt.ToCanonicalDirection(d)
}

// TransformNormal transforms surface normal n across orthogonal basis bt into Canonical space (B * n).
func TransformNormal(bt BasisTransform, n Vec3) Vec3 {
	return bt.ToCanonicalNormal(n)
}

// TransformNormalAffine transforms surface normal n under an arbitrary invertible 3x3
// linear matrix m (including non-uniform and negative scales):
// n' = normalize(sign(det(m)) * cof(m) * n).
func TransformNormalAffine(m Mat3, n Vec3) Vec3 {
	nm := NormalMat3(m)
	return Normalize(nm.MulVec3(n))
}

// TransformTangent transforms 4D tangent t from bt's source space to Canonical space.
func TransformTangent(bt BasisTransform, t Vec4) Vec4 {
	return bt.ToCanonicalTangent(t)
}

// TransformTangentAffine transforms 4D tangent t under an arbitrary invertible 3x3
// linear matrix m: xyz' = normalize(m * xyz), w' = w * sign(det(m)) * (flipsUvV ? -1 : +1).
func TransformTangentAffine(m Mat3, t Vec4, flipsUvV bool) Vec4 {
	v := Normalize(m.MulVec3(Vec3{X: t.X, Y: t.Y, Z: t.Z}))
	s := detSign(m.Det())
	if flipsUvV {
		s = -s
	}
	return Vec4{X: v.X, Y: v.Y, Z: v.Z, W: t.W * s}
}

// TransformQuaternionXYZW transforms Hamilton quaternion q (XYZW) from bt's source space
// to Canonical space: v' = sign(det(B)) * (B * v), w' = w.
func TransformQuaternionXYZW(bt BasisTransform, q Quat) Quat {
	return bt.ToCanonicalQuaternionXYZW(q)
}

// TransformMeshIndices swaps (i1, i2) of every triangle in-place iff flipsWinding is true.
func TransformMeshIndices(indices []uint32, flipsWinding bool) error {
	if len(indices)%3 != 0 {
		return fmt.Errorf("%w: triangle index count %d is not a multiple of 3", ErrInvalidMesh, len(indices))
	}
	if !flipsWinding {
		return nil
	}
	for i := 0; i+2 < len(indices); i += 3 {
		indices[i+1], indices[i+2] = indices[i+2], indices[i+1]
	}
	return nil
}

func validateMeshBuffers(mesh *MeshBuffers) error {
	if mesh == nil {
		return fmt.Errorf("%w: nil mesh buffers", ErrInvalidMesh)
	}
	if len(mesh.Indices)%3 != 0 {
		return fmt.Errorf("%w: index count %d is not a multiple of 3", ErrInvalidMesh, len(mesh.Indices))
	}
	nVerts := len(mesh.Positions)
	if len(mesh.Normals) > 0 && len(mesh.Normals) != nVerts {
		return fmt.Errorf("%w: normals count %d != positions count %d", ErrInvalidMesh, len(mesh.Normals), nVerts)
	}
	if len(mesh.Tangents) > 0 && len(mesh.Tangents) != nVerts {
		return fmt.Errorf("%w: tangents count %d != positions count %d", ErrInvalidMesh, len(mesh.Tangents), nVerts)
	}
	if len(mesh.UVs) > 0 && len(mesh.UVs) != nVerts {
		return fmt.Errorf("%w: uvs count %d != positions count %d", ErrInvalidMesh, len(mesh.UVs), nVerts)
	}
	nVertsU64 := uint64(nVerts)
	for _, idx := range mesh.Indices {
		if uint64(idx) >= nVertsU64 {
			return fmt.Errorf("%w: index %d out of range [0, %d)", ErrInvalidMesh, idx, nVerts)
		}
	}
	return nil
}

// ConvertMeshToCanonical atomically converts mesh positions, optional normals, tangents,
// UVs, and triangle winding indices from bt's source space into Canonical space in-place.
func ConvertMeshToCanonical(bt BasisTransform, mesh *MeshBuffers) error {
	if err := validateMeshBuffers(mesh); err != nil {
		return err
	}
	for i := range mesh.Positions {
		mesh.Positions[i] = bt.ToCanonicalPoint(mesh.Positions[i])
	}
	for i := range mesh.Normals {
		mesh.Normals[i] = bt.ToCanonicalNormal(mesh.Normals[i])
	}
	for i := range mesh.Tangents {
		mesh.Tangents[i] = bt.ToCanonicalTangent(mesh.Tangents[i])
	}
	if bt.FlipsUvV {
		for i := range mesh.UVs {
			mesh.UVs[i][1] = 1.0 - mesh.UVs[i][1]
		}
	}
	return TransformMeshIndices(mesh.Indices, bt.FlipsWinding)
}

// ConvertMeshFromCanonical atomically converts mesh positions, optional normals, tangents,
// UVs, and triangle winding indices from Canonical space into bt's source space in-place.
func ConvertMeshFromCanonical(bt BasisTransform, mesh *MeshBuffers) error {
	if err := validateMeshBuffers(mesh); err != nil {
		return err
	}
	for i := range mesh.Positions {
		mesh.Positions[i] = bt.FromCanonicalPoint(mesh.Positions[i])
	}
	for i := range mesh.Normals {
		mesh.Normals[i] = bt.FromCanonicalNormal(mesh.Normals[i])
	}
	for i := range mesh.Tangents {
		mesh.Tangents[i] = bt.FromCanonicalTangent(mesh.Tangents[i])
	}
	if bt.FlipsUvV {
		for i := range mesh.UVs {
			mesh.UVs[i][1] = 1.0 - mesh.UVs[i][1]
		}
	}
	return TransformMeshIndices(mesh.Indices, bt.FlipsWinding)
}

// ConvertMeshToCanonical atomically converts mesh buffers from bt's source space to Canonical space.
func (bt BasisTransform) ConvertMeshToCanonical(mesh *MeshBuffers) error {
	return ConvertMeshToCanonical(bt, mesh)
}

// ConvertMeshFromCanonical atomically converts mesh buffers from Canonical space to bt's source space.
func (bt BasisTransform) ConvertMeshFromCanonical(mesh *MeshBuffers) error {
	return ConvertMeshFromCanonical(bt, mesh)
}

// SignedVolume computes the signed volume of a closed triangle mesh.
// A closed mesh with outward-facing CCW winding in Canonical RH space has SignedVolume > 0.
// Returns 0 without panicking if positions is empty, indices is empty or not a multiple of 3,
// or any triangle index is out of bounds.
func SignedVolume(positions []Vec3, indices []uint32) float64 {
	if len(positions) == 0 || len(indices) < 3 || len(indices)%3 != 0 {
		return 0
	}
	nVerts := uint64(len(positions))
	ref := positions[0]
	var vol6 float64
	for i := 0; i+2 < len(indices); i += 3 {
		i0, i1, i2 := indices[i], indices[i+1], indices[i+2]
		if uint64(i0) >= nVerts || uint64(i1) >= nVerts || uint64(i2) >= nVerts {
			return 0
		}
		v0 := positions[i0]
		v1 := positions[i1]
		v2 := positions[i2]
		p0 := Vec3{X: v0.X - ref.X, Y: v0.Y - ref.Y, Z: v0.Z - ref.Z}
		p1 := Vec3{X: v1.X - ref.X, Y: v1.Y - ref.Y, Z: v1.Z - ref.Z}
		p2 := Vec3{X: v2.X - ref.X, Y: v2.Y - ref.Y, Z: v2.Z - ref.Z}
		vol6 += Dot(p0, Cross(p1, p2))
	}
	return vol6 / 6.0
}

// PerturbTopLeftNormalMap applies an OpenGL +Y tangent-space normal sample under
// DervGen's Top-Left UV contract (B_gl = cross(N, T) * tangent.w).
func PerturbTopLeftNormalMap(normal Vec3, tangent Vec4, tsNormal Vec3) Vec3 {
	t := Vec3{X: tangent.X, Y: tangent.Y, Z: tangent.Z}
	b := Cross(normal, t)
	b = Vec3{X: b.X * tangent.W, Y: b.Y * tangent.W, Z: b.Z * tangent.W}
	return Normalize(Vec3{
		X: t.X*tsNormal.X + b.X*tsNormal.Y + normal.X*tsNormal.Z,
		Y: t.Y*tsNormal.X + b.Y*tsNormal.Y + normal.Y*tsNormal.Z,
		Z: t.Z*tsNormal.X + b.Z*tsNormal.Y + normal.Z*tsNormal.Z,
	})
}

// LookAtYawNegZ returns the right-handed yaw angle (radians, CCW around +Y)
// rotating canonical forward (0, 0, -1) onto the horizontal direction (dx, 0, dz).
func LookAtYawNegZ(dx, dz float64) float64 {
	if dx == 0 && dz == 0 {
		return 0
	}
	return math.Atan2(-dx, -dz)
}

// RotateY rotates a horizontal vector (x, z) around +Y by yawRad (right-handed CCW).
func RotateY(x, z, yawRad float64) (rx, rz float64) {
	s, c := math.Sincos(yawRad)
	return x*c + z*s, -x*s + z*c
}

// LookAtRH builds a canonical Right-Handed view matrix (column-major) and camera basis
// with camera forward pointing from eye toward target along local -Z.
// Safely falls back to a valid orthonormal right-handed basis when eye == target,
// up is zero-length, or forward is collinear with up (matching tecton mat4LookAt).
func LookAtRH(eye, target, up Vec3) (view Mat4, right, camUp, forward Vec3) {
	if !isFiniteVec3(eye) || !isFiniteVec3(target) {
		return mat4Identity(), Vec3{X: 1, Y: 0, Z: 0}, Vec3{X: 0, Y: 1, Z: 0}, Vec3{X: 0, Y: 0, Z: -1}
	}
	diff := Vec3{X: target.X - eye.X, Y: target.Y - eye.Y, Z: target.Z - eye.Z}
	if Dot(diff, diff) < 1e-24 {
		forward = Vec3{X: 0, Y: 0, Z: -1}
	} else {
		forward = Normalize(diff)
	}

	var rawRight Vec3
	if isFiniteVec3(up) {
		rawRight = Cross(forward, up)
	}
	if !isFiniteVec3(rawRight) || Dot(rawRight, rawRight) < 1e-12 {
		safeUp := Vec3{X: 1, Y: 0, Z: 0}
		if math.Abs(forward.Z) < 0.9 {
			safeUp = Vec3{X: 0, Y: 0, Z: -1}
		}
		rawRight = Cross(forward, safeUp)
	}
	right = Normalize(rawRight)
	camUp = Cross(right, forward)
	back := Vec3{X: -forward.X, Y: -forward.Y, Z: -forward.Z}

	view = Mat4{
		right.X, camUp.X, back.X, 0,
		right.Y, camUp.Y, back.Y, 0,
		right.Z, camUp.Z, back.Z, 0,
		-Dot(right, eye), -Dot(camUp, eye), -Dot(back, eye), 1,
	}
	return view, right, camUp, forward
}

// PerspectiveRHZO builds a canonical Right-Handed Zero-to-One Standard-Z perspective
// projection matrix (column-major, near -> 0, far -> 1).
func PerspectiveRHZO(fovYRad, aspect, zNear, zFar float64) Mat4 {
	if !isFiniteFloat(fovYRad) || !isFiniteFloat(aspect) || !isFiniteFloat(zNear) || !isFiniteFloat(zFar) ||
		fovYRad <= 0 || fovYRad >= math.Pi || aspect <= 0 || zNear <= 0 || zFar <= zNear {
		return mat4Identity()
	}
	f := 1.0 / math.Tan(fovYRad*0.5)
	nf := 1.0 / (zNear - zFar)
	return Mat4{
		f / aspect, 0, 0, 0,
		0, f, 0, 0,
		0, 0, zFar * nf, -1,
		0, 0, zFar * zNear * nf, 0,
	}
}

// PerspectiveRHRevZ builds a canonical Right-Handed Zero-to-One Reverse-Z perspective
// projection matrix (column-major, near -> 1, far -> 0).
func PerspectiveRHRevZ(fovYRad, aspect, zNear, zFar float64) Mat4 {
	if !isFiniteFloat(fovYRad) || !isFiniteFloat(aspect) || !isFiniteFloat(zNear) || !isFiniteFloat(zFar) ||
		fovYRad <= 0 || fovYRad >= math.Pi || aspect <= 0 || zNear <= 0 || zFar <= zNear {
		return mat4Identity()
	}
	f := 1.0 / math.Tan(fovYRad*0.5)
	fn := 1.0 / (zFar - zNear)
	return Mat4{
		f / aspect, 0, 0, 0,
		0, f, 0, 0,
		0, 0, zNear * fn, -1,
		0, 0, zFar * zNear * fn, 0,
	}
}

// OrthoRHZO builds a canonical Right-Handed Zero-to-One orthographic projection matrix (column-major).
func OrthoRHZO(left, right, bottom, top, zNear, zFar float64) Mat4 {
	rl := 1.0 / (right - left)
	tb := 1.0 / (top - bottom)
	fn := 1.0 / (zFar - zNear)
	return Mat4{
		2.0 * rl, 0, 0, 0,
		0, 2.0 * tb, 0, 0,
		0, 0, -fn, 0,
		-(right + left) * rl, -(top + bottom) * tb, -zNear * fn, 1,
	}
}

// EulerToQuatXYZW converts right-handed Euler angles (rx, ry, rz in radians) into a
// Hamilton quaternion in canonical XYZW layout using the specified rotation order:
//   - "XYZ": extrinsic X-Y-Z (intrinsic Z-Y-X), R_z * R_y * R_x
//   - "YXZ": camera/DCC default intrinsic Y-X-Z, R_y * R_x * R_z
//
// For new call sites, prefer EulerToQuat with explicit (EulerOrder, EulerMode) or
// named helpers such as EulerYXZIntrinsicToQuat and EulerXYZExtrinsicToQuat.
func EulerToQuatXYZW(rx, ry, rz float64, order string) (Quat, error) {
	angles := Vec3{X: rx, Y: ry, Z: rz}
	switch order {
	case "XYZ":
		return EulerToQuat(angles, EulerXYZ, EulerExtrinsic), nil
	case "YXZ":
		return EulerToQuat(angles, EulerYXZ, EulerIntrinsic), nil
	default:
		return Quat{}, fmt.Errorf("%w: unsupported euler order %q", ErrInvalidConvention, order)
	}
}

// Fixed64ToInt truncates a Q32.32 signed fixed-point value toward zero,
// matching `aether::Fixed64::to_int()` bit-for-bit (INV-05).
func Fixed64ToInt(raw int64) int32 {
	const one = int64(1) << 32
	q := raw / one
	if q < math.MinInt32 {
		return math.MinInt32
	}
	if q > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(q)
}

// EnvMapDirToUV maps a canonical unit direction to equirectangular UV using kPlusXAtHalf (INV-06).
func EnvMapDirToUV(dir Vec3) (u, v float64) {
	d := Normalize(dir)
	u = math.Atan2(d.Z, d.X)/(2.0*math.Pi) + 0.5
	y := math.Max(-1.0, math.Min(1.0, d.Y))
	v = math.Acos(y) / math.Pi
	return u, v
}

// PixelCenterToUV maps integer Top-Left pixel coordinates (px, py) to texel-center UV (INV-08).
func PixelCenterToUV(px, py, width, height int) (u, v float64) {
	if width <= 0 || height <= 0 {
		return 0, 0
	}
	return (float64(px) + 0.5) / float64(width), (float64(py) + 0.5) / float64(height)
}

// UVToNDCYUp maps Top-Left UV [0, 1]^2 to canonical Y-Up NDC [-1, 1]^2 (INV-08).
func UVToNDCYUp(u, v float64) (ndcX, ndcY float64) {
	return u*2.0 - 1.0, 1.0 - v*2.0
}

func detSign(det float64) float64 {
	if det < 0 {
		return -1.0
	}
	return 1.0
}

func quatMul(a, b Quat) Quat {
	return Quat{
		X: a.W*b.X + a.X*b.W + a.Y*b.Z - a.Z*b.Y,
		Y: a.W*b.Y - a.X*b.Z + a.Y*b.W + a.Z*b.X,
		Z: a.W*b.Z + a.X*b.Y - a.Y*b.X + a.Z*b.W,
		W: a.W*b.W - a.X*b.X - a.Y*b.Y - a.Z*b.Z,
	}
}
