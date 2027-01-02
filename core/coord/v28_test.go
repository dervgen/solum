package coord

import (
	"encoding/json"
	"math"
	"testing"
)

// Compile-time backward-compatibility assertions (X425-03).
var (
	_ func() [10]Preset = AllPresets
	_ func() [14]Preset = AllPresetsV28
)

func TestV28_ExtendedDCCPresets_And_RoundTrip_INV14(t *testing.T) {
	p10 := AllPresets()
	p14 := AllPresetsV28()
	for i := range 10 {
		if p14[i] != p10[i] {
			t.Fatalf("AllPresetsV28()[%d] = %q, want %q (backward-compat prefix mismatch)", i, p14[i], p10[i])
		}
	}

	type presetExpect struct {
		preset        Preset
		name          string
		handedness    string
		up            string
		forward       string
		metersPerUnit float64
		frontFace     string
		uvOrigin      string
		normalMapY    string
		extrinsics    ExtrinsicsKind
		basis         Mat3
		det           float64
		flipsWinding  bool
		flipsUvV      bool
		flipsTangentW bool
		flipsNormalG  bool
	}

	extended := []presetExpect{
		{
			preset:        PresetMayaRHYUpCm,
			name:          "MayaRH_YUp_Cm",
			handedness:    HandednessRight,
			up:            AxisPosY,
			forward:       AxisNegZ,
			metersPerUnit: 0.01,
			frontFace:     FrontFaceCCW,
			uvOrigin:      UvOriginBottomLeft,
			normalMapY:    NormalMapYOpenGLPlusY,
			extrinsics:    ExtrinsicsCameraToWorld,
			basis:         Mat3{1, 0, 0, 0, 1, 0, 0, 0, 1},
			det:           1,
			flipsWinding:  false,
			flipsUvV:      true,
			flipsTangentW: true,
			flipsNormalG:  false,
		},
		{
			preset:        PresetHoudiniRHYUpRowVec,
			name:          "HoudiniRH_YUp_RowVec",
			handedness:    HandednessRight,
			up:            AxisPosY,
			forward:       AxisNegZ,
			metersPerUnit: 1.0,
			frontFace:     FrontFaceCCW,
			uvOrigin:      UvOriginBottomLeft,
			normalMapY:    NormalMapYOpenGLPlusY,
			extrinsics:    ExtrinsicsCameraToWorld,
			basis:         Mat3{1, 0, 0, 0, 1, 0, 0, 0, 1},
			det:           1,
			flipsWinding:  false,
			flipsUvV:      true,
			flipsTangentW: true,
			flipsNormalG:  false,
		},
		{
			preset:        PresetThreeDsMaxRHZUpInch,
			name:          "ThreeDsMaxRH_ZUp_Inch",
			handedness:    HandednessRight,
			up:            AxisPosZ,
			forward:       AxisPosY,
			metersPerUnit: 0.0254,
			frontFace:     FrontFaceCCW,
			uvOrigin:      UvOriginBottomLeft,
			normalMapY:    NormalMapYOpenGLPlusY,
			extrinsics:    ExtrinsicsCameraToWorld,
			basis:         Mat3{1, 0, 0, 0, 0, 1, 0, -1, 0},
			det:           1,
			flipsWinding:  false,
			flipsUvV:      true,
			flipsTangentW: true,
			flipsNormalG:  false,
		},
		{
			preset:        PresetColmapOpenCVW2C,
			name:          "ColmapOpenCV_W2C",
			handedness:    HandednessRight,
			up:            AxisNegY,
			forward:       AxisPosZ,
			metersPerUnit: 1.0,
			frontFace:     FrontFaceCCW,
			uvOrigin:      UvOriginTopLeft,
			normalMapY:    NormalMapYOpenGLPlusY,
			extrinsics:    ExtrinsicsWorldToCamera,
			basis:         Mat3{1, 0, 0, 0, -1, 0, 0, 0, -1},
			det:           1,
			flipsWinding:  false,
			flipsUvV:      false,
			flipsTangentW: false,
			flipsNormalG:  false,
		},
	}

	for _, tc := range extended {
		t.Run("spec/"+tc.name, func(t *testing.T) {
			if tc.preset.String() != tc.name {
				t.Fatalf("Preset.String() = %q, want %q", tc.preset.String(), tc.name)
			}
			parsed, err := ParsePreset(tc.name)
			if err != nil || parsed != tc.preset {
				t.Fatalf("ParsePreset(%q) = (%q, %v)", tc.name, parsed, err)
			}
			conv, err := tc.preset.Convention()
			if err != nil {
				t.Fatalf("Preset.Convention(%q): %v", tc.name, err)
			}
			if err := conv.Validate(); err != nil {
				t.Fatalf("Convention.Validate(%q): %v", tc.name, err)
			}
			if conv.Handedness != tc.handedness || conv.Up != tc.up || conv.Forward != tc.forward ||
				!almostEqualTol(conv.MetersPerUnit, tc.metersPerUnit, tolF64) ||
				conv.FrontFace != tc.frontFace || conv.UvOrigin != tc.uvOrigin || conv.NormalMapY != tc.normalMapY {
				t.Fatalf("Convention mismatch for %s: got %+v", tc.name, conv)
			}
			if tc.preset == PresetColmapOpenCVW2C {
				if conv.ExtrinsicsKind != ExtrinsicsWorldToCamera || conv.ExtrinsicsKind.String() != "WorldToCamera" {
					t.Fatalf("ColmapOpenCV_W2C ExtrinsicsKind = %q, want WorldToCamera", conv.ExtrinsicsKind)
				}
				if conv.IsCanonical() {
					t.Fatalf("ColmapOpenCV_W2C must not report IsCanonical()")
				}
			}

			bt, err := NewBasisTransformForPreset(tc.preset)
			if err != nil {
				t.Fatalf("NewBasisTransformForPreset(%q): %v", tc.name, err)
			}
			assertMat3Near(t, tc.name+"_basis", bt.ToCanonicalBasis, tc.basis, tolF64)
			if !almostEqualTol(bt.Det, tc.det, tolF64) {
				t.Fatalf("%s Det = %v, want %v", tc.name, bt.Det, tc.det)
			}
			if bt.ExtrinsicsKind != tc.extrinsics {
				t.Fatalf("%s ExtrinsicsKind = %q, want %q", tc.name, bt.ExtrinsicsKind, tc.extrinsics)
			}
			if bt.FlipsWinding != tc.flipsWinding || bt.FlipsUvV != tc.flipsUvV ||
				bt.FlipsTangentW != tc.flipsTangentW || bt.FlipsNormalG != tc.flipsNormalG {
				t.Fatalf("%s flags mismatch: got (%v,%v,%v,%v) want (%v,%v,%v,%v)",
					tc.name, bt.FlipsWinding, bt.FlipsUvV, bt.FlipsTangentW, bt.FlipsNormalG,
					tc.flipsWinding, tc.flipsUvV, tc.flipsTangentW, tc.flipsNormalG)
			}
		})
	}

	// Verify INV-14 round-trip identity and JSON round-trip across ALL 14 presets.
	g := loadGoldenV2(t)
	prim := g.CanonicalPrimitives
	canPt := vec3FromArr(prim.G1Point)
	canDir := vec3FromArr(prim.G1Direction)
	canQuat := quatFromArr(prim.G2QuatNegHemisphereXYZW)
	canDQDT := quatFromArr(prim.G2CubicSplineDQDTXYZW)
	canNorm := vec3FromArr(prim.G3Normal)
	canTan := vec4FromArr(prim.G3TangentXYZW)
	canTetVerts := make([]Vec3, len(prim.G4TetrahedronVertices))
	for i, v := range prim.G4TetrahedronVertices {
		canTetVerts[i] = vec3FromArr(v)
	}
	canTetIndices := flattenIndices(prim.G4TetrahedronIndices)
	canMat := Mat4FromTRS(canPt, canQuat, Vec3{X: 1.5, Y: 0.75, Z: 2.25})

	for _, preset := range AllPresetsV28() {
		t.Run("roundtrip/"+preset.String(), func(t *testing.T) {
			conv, err := preset.Convention()
			if err != nil {
				t.Fatalf("preset.Convention: %v", err)
			}
			encoded, err := json.Marshal(conv)
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			decoded, err := ParseConventionJSON(encoded)
			if err != nil {
				t.Fatalf("ParseConventionJSON: %v (json=%s)", err, string(encoded))
			}
			if decoded != conv {
				t.Fatalf("JSON round-trip mismatch: got %+v, want %+v", decoded, conv)
			}

			err = WithCoordSystem(preset, func(bt BasisTransform) error {
				assertVec3Near(t, "point", bt.ToCanonicalPoint(bt.FromCanonicalPoint(canPt)), canPt, tolF64)
				assertVec3Near(t, "dir", bt.ToCanonicalDirection(bt.FromCanonicalDirection(canDir)), canDir, tolF64)
				assertVec3Near(t, "normal", bt.ToCanonicalNormal(bt.FromCanonicalNormal(canNorm)), canNorm, tolF64)
				assertVec4Near(t, "tangent", bt.ToCanonicalTangent(bt.FromCanonicalTangent(canTan)), canTan, tolF64)
				assertQuatNear(t, "quat", bt.ToCanonicalQuaternionXYZW(bt.FromCanonicalQuaternionXYZW(canQuat)), canQuat, tolF64)
				assertQuatNear(t, "dqdt", bt.ToCanonicalQuaternionXYZW(bt.FromCanonicalQuaternionXYZW(canDQDT)), canDQDT, tolF64)
				uSrc, vSrc := bt.FromCanonicalUV(0.25, 0.30)
				uCan, vCan := bt.ToCanonicalUV(uSrc, vSrc)
				if !almostEqualTol(uCan, 0.25, tolF64) || !almostEqualTol(vCan, 0.30, tolF64) {
					t.Fatalf("UV round-trip mismatch: got (%v, %v)", uCan, vCan)
				}
				gCan := bt.ToCanonicalNormalMapG(bt.FromCanonicalNormalMapG(0.85))
				if !almostEqualTol(gCan, 0.85, tolF64) {
					t.Fatalf("NormalMapG round-trip mismatch: got %v", gCan)
				}
				assertMat4Near(t, "mat4", bt.ToCanonicalMat4(bt.FromCanonicalMat4(canMat)), canMat)

				mesh := MeshBuffers{
					Positions: append([]Vec3(nil), canTetVerts...),
					Normals:   []Vec3{canNorm, canNorm, canNorm, canNorm},
					Tangents:  []Vec4{canTan, canTan, canTan, canTan},
					UVs:       [][2]float64{{0.1, 0.2}, {0.3, 0.4}, {0.5, 0.6}, {0.7, 0.8}},
					Indices:   append([]uint32(nil), canTetIndices...),
				}
				if cErr := bt.ConvertMeshFromCanonical(&mesh); cErr != nil {
					t.Fatalf("ConvertMeshFromCanonical: %v", cErr)
				}
				if cErr := bt.ConvertMeshToCanonical(&mesh); cErr != nil {
					t.Fatalf("ConvertMeshToCanonical: %v", cErr)
				}
				for i := range canTetVerts {
					assertVec3Near(t, "tet_pos", mesh.Positions[i], canTetVerts[i], tolF64)
					assertVec3Near(t, "tet_norm", mesh.Normals[i], canNorm, tolF64)
					assertVec4Near(t, "tet_tan", mesh.Tangents[i], canTan, tolF64)
				}
				if vol := SignedVolume(mesh.Positions, mesh.Indices); !almostEqualTol(vol, prim.G4TetrahedronSignedVol, tolF64) || vol <= 0 {
					t.Fatalf("signed volume mismatch: got %v, want %v", vol, prim.G4TetrahedronSignedVol)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("WithCoordSystem(%q): %v", preset, err)
			}
		})
	}
}

func TestV28_Wgs84EcefEnu_PrecisionAndPolarGuard_INV11(t *testing.T) {
	if WGS84SemiMajorAxisM != 6378137.0 || WGS84InverseFlattening != 298.257223563 {
		t.Fatalf("WGS84 constants mismatch")
	}

	// Cardinal ECEF anchor checks.
	assertVec3Near(t, "equator_prime", Wgs84LlaToEcef(0, 0, 0), Vec3{X: WGS84SemiMajorAxisM}, 1e-9)
	assertVec3Near(t, "equator_90e", Wgs84LlaToEcef(0, 90, 0), Vec3{Y: WGS84SemiMajorAxisM}, 1e-9)
	expectedPoleZ := WGS84SemiMajorAxisM * (1.0 - 1.0/WGS84InverseFlattening)
	assertVec3Near(t, "north_pole", Wgs84LlaToEcef(90, 0, 0), Vec3{Z: expectedPoleZ}, 1e-9)
	assertVec3Near(t, "south_pole", Wgs84LlaToEcef(-90, 0, 0), Vec3{Z: -expectedPoleZ}, 1e-9)

	// Canonical axis orientation check: East=+X, Up=+Y, North=-Z.
	originLat, originLon, originAlt := 37.7749, -122.4194, 50.0
	eastStep := Wgs84ToCanonicalEnu(originLat, originLon+0.001, originAlt, originLat, originLon, originAlt)
	if eastStep.X <= 50.0 || math.Abs(eastStep.Z) > 1.0 {
		t.Fatalf("East step must map to +X, got %+v", eastStep)
	}
	northStep := Wgs84ToCanonicalEnu(originLat+0.001, originLon, originAlt, originLat, originLon, originAlt)
	if northStep.Z >= -50.0 || math.Abs(northStep.X) > 1.0 {
		t.Fatalf("North step must map to -Z, got %+v", northStep)
	}
	upStep := Wgs84ToCanonicalEnu(originLat, originLon, originAlt+250.0, originLat, originLon, originAlt)
	assertVec3Near(t, "up_step_250m", upStep, Vec3{Y: 250.0}, 1e-9)

	// INV-11: 1000 km float64 relative subtraction precision <= 1e-9 m.
	originEcef := Wgs84LlaToEcef(originLat, originLon, originAlt)
	sinLat, cosLat := math.Sincos(DegToRad(originLat))
	sinLon, cosLon := math.Sincos(DegToRad(originLon))
	eAxis := Vec3{X: -sinLon, Y: cosLon, Z: 0}
	nAxis := Vec3{X: -sinLat * cosLon, Y: -sinLat * sinLon, Z: cosLat}
	uAxis := Vec3{X: cosLat * cosLon, Y: cosLat * sinLon, Z: sinLat}

	const distE, distN, distU = 600_000.0, 800_000.0, 12_345.6789 // ~1000 km horizontal separation
	targetEcef := Vec3{
		X: originEcef.X + distE*eAxis.X + distN*nAxis.X + distU*uAxis.X,
		Y: originEcef.Y + distE*eAxis.Y + distN*nAxis.Y + distU*uAxis.Y,
		Z: originEcef.Z + distE*eAxis.Z + distN*nAxis.Z + distU*uAxis.Z,
	}
	gotCanon := EcefToEnuCanonical(targetEcef, originEcef, originLat, originLon)
	wantCanon := Vec3{X: distE, Y: distU, Z: -distN}
	assertVec3Near(t, "INV-11_1000km_f64", gotCanon, wantCanon, 1e-9)

	// Anti-fake-green proof: float32 ECEF subtraction over 1000 km loses > 1e-2 m precision.
	targetF32 := Vec3{
		X: float64(float32(targetEcef.X)),
		Y: float64(float32(targetEcef.Y)),
		Z: float64(float32(targetEcef.Z)),
	}
	originF32 := Vec3{
		X: float64(float32(originEcef.X)),
		Y: float64(float32(originEcef.Y)),
		Z: float64(float32(originEcef.Z)),
	}
	gotF32 := EcefToEnuCanonical(targetF32, originF32, originLat, originLon)
	f32Err := math.Sqrt((gotF32.X-wantCanon.X)*(gotF32.X-wantCanon.X) +
		(gotF32.Y-wantCanon.Y)*(gotF32.Y-wantCanon.Y) +
		(gotF32.Z-wantCanon.Z)*(gotF32.Z-wantCanon.Z))
	if f32Err < 1e-2 {
		t.Fatalf("expected float32 ECEF subtraction to lose > 1e-2 m precision, got %g m", f32Err)
	}

	// INV-11: Geodesic 1000 km Wgs84ToCanonicalEnu preserves exact Euclidean chord distance <= 1e-9 m.
	farLat, farLon, farAlt := 46.7749, -122.4194, 1500.0 // ~1000 km north
	farEcef := Wgs84LlaToEcef(farLat, farLon, farAlt)
	gotFar := Wgs84ToCanonicalEnu(farLat, farLon, farAlt, originLat, originLon, originAlt)
	diffEcef := Vec3{X: farEcef.X - originEcef.X, Y: farEcef.Y - originEcef.Y, Z: farEcef.Z - originEcef.Z}
	wantDist := math.Sqrt(Dot(diffEcef, diffEcef))
	gotDist := math.Sqrt(Dot(gotFar, gotFar))
	if math.Abs(gotDist-wantDist) > 1e-9 {
		t.Fatalf("1000 km chord distance error %g > 1e-9 m", math.Abs(gotDist-wantDist))
	}

	// Polar singularity guard (|lat| > 89.9 deg): zero NaN/Inf, exact det=+1, exact distance & altitude.
	polarCases := []struct {
		name string
		lat  float64
		lon  float64
	}{
		{"north_89_95_prime", 89.95, 0.0},
		{"north_89_95_oblique", 89.95, 137.5},
		{"north_90_00", 90.0, 45.0},
		{"south_89_95_prime", -89.95, 0.0},
		{"south_89_95_oblique", -89.95, -73.25},
		{"south_90_00", -90.0, -120.0},
	}
	for _, tc := range polarCases {
		t.Run("polar/"+tc.name, func(t *testing.T) {
			orig := Wgs84LlaToEcef(tc.lat, tc.lon, 100.0)
			// Pure vertical offset (+500 m altitude) must map cleanly to Canonical +Y.
			upCanon := Wgs84ToCanonicalEnu(tc.lat, tc.lon, 600.0, tc.lat, tc.lon, 100.0)
			if !isFiniteVec3(upCanon) {
				t.Fatalf("polar %s upCanon non-finite: %+v", tc.name, upCanon)
			}
			assertVec3Near(t, tc.name+"_up_500m", upCanon, Vec3{Y: 500.0}, 1e-9)

			// Verify polar rotation matrix is orthonormal with det=+1 by probing unit ECEF shifts.
			colX := EcefToEnuCanonical(Vec3{X: orig.X + 1, Y: orig.Y, Z: orig.Z}, orig, tc.lat, tc.lon)
			colY := EcefToEnuCanonical(Vec3{X: orig.X, Y: orig.Y + 1, Z: orig.Z}, orig, tc.lat, tc.lon)
			colZ := EcefToEnuCanonical(Vec3{X: orig.X, Y: orig.Y, Z: orig.Z + 1}, orig, tc.lat, tc.lon)
			if !isFiniteVec3(colX) || !isFiniteVec3(colY) || !isFiniteVec3(colZ) {
				t.Fatalf("polar %s basis columns non-finite", tc.name)
			}
			det := Det3(colX, colY, colZ)
			if !almostEqualTol(det, 1.0, 1e-9) {
				t.Fatalf("polar %s det = %.15g, want +1", tc.name, det)
			}

			// 1000 km displacement from polar anchor preserves Euclidean norm <= 1e-9 m.
			shift := Vec3{X: 600_000.0, Y: -800_000.0, Z: 10_000.0}
			moved := EcefToEnuCanonical(Vec3{X: orig.X + shift.X, Y: orig.Y + shift.Y, Z: orig.Z + shift.Z}, orig, tc.lat, tc.lon)
			if !isFiniteVec3(moved) {
				t.Fatalf("polar %s moved non-finite", tc.name)
			}
			errDist := math.Abs(math.Sqrt(Dot(moved, moved)) - math.Sqrt(Dot(shift, shift)))
			if errDist > 1e-9 {
				t.Fatalf("polar %s 1000 km distance err = %g > 1e-9 m", tc.name, errDist)
			}
		})
	}

	// NedToCanonical: (N, E, D) -> (E, -D, -N), det = +1.
	assertVec3Near(t, "ned_north", NedToCanonical(Vec3{X: 1, Y: 0, Z: 0}), Vec3{Z: -1}, tolF64)
	assertVec3Near(t, "ned_east", NedToCanonical(Vec3{X: 0, Y: 1, Z: 0}), Vec3{X: 1}, tolF64)
	assertVec3Near(t, "ned_down", NedToCanonical(Vec3{X: 0, Y: 0, Z: 1}), Vec3{Y: -1}, tolF64)
	assertVec3Near(t, "ned_general", NedToCanonical(Vec3{X: 3.5, Y: -2.25, Z: 7.75}), Vec3{X: -2.25, Y: -7.75, Z: -3.5}, tolF64)
	if det := Det3(NedToCanonical(Vec3{X: 1}), NedToCanonical(Vec3{Y: 1}), NedToCanonical(Vec3{Z: 1})); !almostEqualTol(det, 1.0, tolF64) {
		t.Fatalf("NedToCanonical det = %v, want +1", det)
	}

	// Non-finite inputs fail closed to zero Vec3.
	if got := Wgs84LlaToEcef(math.NaN(), 0, 0); got != (Vec3{}) {
		t.Fatalf("Wgs84LlaToEcef(NaN) = %+v, want zero", got)
	}
	if got := EcefToEnuCanonical(Vec3{X: math.Inf(1)}, Vec3{}, 0, 0); got != (Vec3{}) {
		t.Fatalf("EcefToEnuCanonical(Inf) = %+v, want zero", got)
	}
	if got := Wgs84ToCanonicalEnu(0, 0, 0, math.NaN(), 0, 0); got != (Vec3{}) {
		t.Fatalf("Wgs84ToCanonicalEnu(NaN) = %+v, want zero", got)
	}
}

func TestV28_QuatUnwrapAndMirrorYZ_INV12_NEG425_03(t *testing.T) {
	// NEG-425-03 / INV-12: Continuous rotation crossing 180 degrees.
	// Raw w >= 0 clamping causes an antipodal discontinuity (dot < -0.9, RED).
	const numFrames = 11
	rawClamped := make([]QuatXYZW, numFrames)
	for i := range numFrames {
		angleDeg := 170.0 + float64(i)*2.0 // 170° .. 190° across 180°
		q := So3ExpQuat(Vec3{Y: DegToRad(angleDeg)})
		if q.W < 0 {
			q = QuatXYZW{X: -q.X, Y: -q.Y, Z: -q.Z, W: -q.W}
		}
		rawClamped[i] = q
	}

	// Prove RED: raw w>=0 clamped sequence exhibits an adjacent dot < -0.9 jump.
	minRawDot := 1.0
	for i := 1; i < len(rawClamped); i++ {
		d := rawClamped[i-1].X*rawClamped[i].X +
			rawClamped[i-1].Y*rawClamped[i].Y +
			rawClamped[i-1].Z*rawClamped[i].Z +
			rawClamped[i-1].W*rawClamped[i].W
		if d < minRawDot {
			minRawDot = d
		}
	}
	if minRawDot >= -0.9 {
		t.Fatalf("NEG-425-03 RED probe failed: expected raw w>=0 clamped sequence to have dot < -0.9, got minDot=%v", minRawDot)
	}

	// Keep snapshot to confirm UnwrapQuatSequence does NOT mutate input slice.
	rawSnapshot := append([]QuatXYZW(nil), rawClamped...)
	unwrapped := UnwrapQuatSequence(rawClamped)
	for i := range rawClamped {
		if rawClamped[i] != rawSnapshot[i] {
			t.Fatalf("UnwrapQuatSequence mutated caller input at frame %d", i)
		}
	}
	for i := 1; i < len(unwrapped); i++ {
		d := unwrapped[i-1].X*unwrapped[i].X +
			unwrapped[i-1].Y*unwrapped[i].Y +
			unwrapped[i-1].Z*unwrapped[i].Z +
			unwrapped[i-1].W*unwrapped[i].W
		if d < 0.99 {
			t.Fatalf("INV-12 failed at frame %d: dot=%v, want >= 0.99", i, d)
		}
		// Must preserve identical 3D rotation matrix.
		assertMat3Near(t, "unwrap_rot_parity", QuatToMat3(unwrapped[i]), QuatToMat3(rawClamped[i]), tolF64)
	}

	// In-place variant matches copy variant identically.
	inPlace := append([]QuatXYZW(nil), rawClamped...)
	UnwrapQuatSequenceInPlace(inPlace)
	for i := range unwrapped {
		if inPlace[i] != unwrapped[i] {
			t.Fatalf("UnwrapQuatSequenceInPlace[%d] = %+v, want %+v", i, inPlace[i], unwrapped[i])
		}
	}

	// Empty and single-element edge cases.
	if got := UnwrapQuatSequence(nil); got != nil {
		t.Fatalf("UnwrapQuatSequence(nil) = %v, want nil", got)
	}
	if got := UnwrapQuatSequence([]QuatXYZW{}); got != nil {
		t.Fatalf("UnwrapQuatSequence(empty) = %v, want nil", got)
	}
	single := []QuatXYZW{{X: 0.1, Y: -0.2, Z: 0.3, W: -0.9273618495495703}}
	if got := UnwrapQuatSequence(single); len(got) != 1 || got[0] != single[0] {
		t.Fatalf("UnwrapQuatSequence(single) = %v, want %v", got, single)
	}

	// INV-12: QuatMirrorYZ involution (<= 1e-12) and M_yz * R * M_yz equivalence.
	mirrorSamples := []QuatXYZW{
		EulerYXZIntrinsicToQuat(Vec3{X: -0.5676, Y: 1.2870, Z: 0.7194}),
		QuatNormalize(QuatXYZW{X: 0.25, Y: -0.60, Z: 0.45, W: -0.61}), // negative hemisphere
		{W: 1},
	}
	for idx, q := range mirrorSamples {
		mirrored := QuatMirrorYZ(q)
		wantDirect := QuatXYZW{X: q.X, Y: -q.Y, Z: -q.Z, W: q.W}
		assertQuatNear(t, "mirror_formula", mirrored, wantDirect, tolF64)

		doubleMirrored := QuatMirrorYZ(mirrored)
		assertQuatNear(t, "mirror_involution", doubleMirrored, q, tolF64)

		// Verify R(QuatMirrorYZ(q)) == diag(-1,1,1) * R(q) * diag(-1,1,1).
		r := QuatToMat3(q)
		wantMRM := Mat3{
			r[0], -r[1], -r[2],
			-r[3], r[4], r[5],
			-r[6], r[7], r[8],
		}
		assertMat3Near(t, "mirror_mat3_equiv", QuatToMat3(mirrored), wantMRM, tolF64)
		if idx < 0 {
			t.Fatal("unreachable")
		}
	}
}

func TestV28_So3ExpLog_RightAndWorld_INV13(t *testing.T) {
	axis := Normalize(Vec3{X: 0.37, Y: -0.71, Z: 0.59})
	angles := []float64{
		0.0,
		1e-8,
		1e-7,
		5e-5,
		0.9999e-4,
		1e-4,
		1.0001e-4,
		1e-2,
		0.75,
		1.85,
		math.Pi - 1e-4,
	}

	baseQ := EulerYXZIntrinsicToQuat(Vec3{X: -0.5676, Y: 1.2870, Z: 0.7194})

	for _, angle := range angles {
		phi := Vec3{X: axis.X * angle, Y: axis.Y * angle, Z: axis.Z * angle}

		qExp := So3ExpQuat(phi)
		if !isFiniteQuat(qExp) {
			t.Fatalf("So3ExpQuat(angle=%g) non-finite: %+v", angle, qExp)
		}
		if !almostEqualTol(quatNorm(qExp), 1.0, tolF64) {
			t.Fatalf("So3ExpQuat(angle=%g) norm = %.17g, want 1", angle, quatNorm(qExp))
		}
		phiLog := So3LogQuat(qExp)
		if !isFiniteVec3(phiLog) {
			t.Fatalf("So3LogQuat(angle=%g) non-finite: %+v", angle, phiLog)
		}
		assertVec3Near(t, "So3Log(So3Exp(phi))", phiLog, phi, tolF64)

		// Negative-hemisphere double-cover must map to identical tangent vector.
		negQ := QuatXYZW{X: -qExp.X, Y: -qExp.Y, Z: -qExp.Z, W: -qExp.W}
		assertVec3Near(t, "So3Log(-q)", So3LogQuat(negQ), phi, tolF64)

		// Right (body-frame) round-trip.
		qRight := So3ExpRight(baseQ, phi)
		if !isFiniteQuat(qRight) || !almostEqualTol(quatNorm(qRight), 1.0, tolF64) {
			t.Fatalf("So3ExpRight(angle=%g) invalid: %+v", angle, qRight)
		}
		gotPhiRight := So3LogRight(baseQ, qRight)
		assertVec3Near(t, "So3LogRight(q, So3ExpRight(q, phi))", gotPhiRight, phi, tolF64)
		assertQuatSameRotation(t, "So3ExpRight(q, So3LogRight)", So3ExpRight(baseQ, gotPhiRight), qRight, tolF64)

		// World (left-frame) round-trip.
		qWorld := So3ExpWorld(baseQ, phi)
		if !isFiniteQuat(qWorld) || !almostEqualTol(quatNorm(qWorld), 1.0, tolF64) {
			t.Fatalf("So3ExpWorld(angle=%g) invalid: %+v", angle, qWorld)
		}
		gotPhiWorld := So3LogWorld(baseQ, qWorld)
		assertVec3Near(t, "So3LogWorld(q, So3ExpWorld(q, phi))", gotPhiWorld, phi, tolF64)
		assertQuatSameRotation(t, "So3ExpWorld(q, So3LogWorld)", So3ExpWorld(baseQ, gotPhiWorld), qWorld, tolF64)
	}

	// Non-commutativity & Adjoint check: Right (body) vs World (left) perturbation MUST diverge
	// when phi is not aligned with baseQ's rotation axis, and satisfy phi_world = R(baseQ) * phi_right.
	q90Y := So3ExpQuat(Vec3{Y: math.Pi * 0.5})
	phiX := Vec3{X: 0.7}
	qAfterRight := So3ExpRight(q90Y, phiX)
	qAfterWorld := So3ExpWorld(q90Y, phiX)
	relAngle := math.Sqrt(Dot(So3LogRight(qAfterRight, qAfterWorld), So3LogRight(qAfterRight, qAfterWorld)))
	if relAngle < 0.5 {
		t.Fatalf("So3ExpRight vs So3ExpWorld must not commute on orthogonal axes, got relAngle=%v rad", relAngle)
	}
	// Adjoint identity: Exp(R * phi) * q == q * Exp(phi).
	phiAdjoint := QuatRotateVec(baseQ, Vec3{X: 0.42, Y: -0.31, Z: 0.53})
	assertVec3Near(t, "adjoint_world_from_right", So3LogWorld(baseQ, So3ExpRight(baseQ, Vec3{X: 0.42, Y: -0.31, Z: 0.53})), phiAdjoint, tolF64)
	assertQuatSameRotation(t, "adjoint_exp_equiv", So3ExpWorld(baseQ, phiAdjoint), So3ExpRight(baseQ, Vec3{X: 0.42, Y: -0.31, Z: 0.53}), tolF64)

	// Non-finite inputs fail closed cleanly.
	if got := So3ExpQuat(Vec3{X: math.NaN()}); got != (QuatXYZW{W: 1}) {
		t.Fatalf("So3ExpQuat(NaN) = %+v, want identity", got)
	}
	if got := So3LogQuat(QuatXYZW{X: math.Inf(1), W: 1}); got != (Vec3{}) {
		t.Fatalf("So3LogQuat(Inf) = %+v, want zero", got)
	}
	if got := So3ExpRight(QuatXYZW{X: math.NaN()}, phiX); got != (QuatXYZW{W: 1}) {
		t.Fatalf("So3ExpRight(NaN q) = %+v, want identity", got)
	}
	if got := So3ExpRight(baseQ, Vec3{X: math.NaN()}); got != QuatNormalize(baseQ) {
		t.Fatalf("So3ExpRight(NaN phi) = %+v, want normalized baseQ", got)
	}
	if got := So3ExpWorld(QuatXYZW{W: math.Inf(1)}, phiX); got != (QuatXYZW{W: 1}) {
		t.Fatalf("So3ExpWorld(Inf q) = %+v, want identity", got)
	}
	if got := So3ExpWorld(baseQ, Vec3{Z: math.Inf(-1)}); got != QuatNormalize(baseQ) {
		t.Fatalf("So3ExpWorld(Inf phi) = %+v, want normalized baseQ", got)
	}
	if got := So3LogRight(QuatXYZW{X: math.NaN()}, baseQ); got != (Vec3{}) {
		t.Fatalf("So3LogRight(NaN) = %+v, want zero", got)
	}
	if got := So3LogWorld(baseQ, QuatXYZW{Y: math.NaN()}); got != (Vec3{}) {
		t.Fatalf("So3LogWorld(NaN) = %+v, want zero", got)
	}
}

func TestV28_DecodeBC5NormalTangent_INV14(t *testing.T) {
	// Super-unit-circle sample (1.0, 1.0) must clamp z=0 and yield finite unit normal without NaN.
	nCorner := DecodeBC5NormalTangent(1.0, 1.0, false)
	if !isFiniteVec3(nCorner) {
		t.Fatalf("DecodeBC5NormalTangent(1, 1, false) non-finite: %+v", nCorner)
	}
	invSqrt2 := 1.0 / math.Sqrt2
	assertVec3Near(t, "bc5_1_1_no_flip", nCorner, Vec3{X: invSqrt2, Y: invSqrt2, Z: 0}, tolF64)
	if !almostEqualTol(math.Sqrt(Dot(nCorner, nCorner)), 1.0, tolF64) {
		t.Fatalf("DecodeBC5NormalTangent(1, 1, false) not unit length: %+v", nCorner)
	}

	nCornerFlip := DecodeBC5NormalTangent(1.0, 1.0, true)
	assertVec3Near(t, "bc5_1_1_flip", nCornerFlip, Vec3{X: invSqrt2, Y: -invSqrt2, Z: 0}, tolF64)

	// Flat normal (0, 0) -> (0, 0, 1).
	assertVec3Near(t, "bc5_flat", DecodeBC5NormalTangent(0.0, 0.0, false), Vec3{Z: 1}, tolF64)

	// Interior sample with and without DirectX green flip.
	wantZ := math.Sqrt(1.0 - 0.3*0.3 - 0.4*0.4)
	assertVec3Near(t, "bc5_interior", DecodeBC5NormalTangent(0.3, 0.4, false), Vec3{X: 0.3, Y: 0.4, Z: wantZ}, tolF64)
	assertVec3Near(t, "bc5_interior_flip", DecodeBC5NormalTangent(0.3, 0.4, true), Vec3{X: 0.3, Y: -0.4, Z: wantZ}, tolF64)

	// Non-finite and overflow samples fail closed to canonical flat tangent normal (0, 0, 1).
	assertVec3Near(t, "bc5_nan", DecodeBC5NormalTangent(math.NaN(), 0.2, false), Vec3{Z: 1}, tolF64)
	assertVec3Near(t, "bc5_inf", DecodeBC5NormalTangent(0.2, math.Inf(1), true), Vec3{Z: 1}, tolF64)
	assertVec3Near(t, "bc5_overflow", DecodeBC5NormalTangent(1e200, 1e200, false), Vec3{Z: 1}, tolF64)
}

func TestV28_QuatSlerp_NonFiniteT_D1_06_NEG425_03(t *testing.T) {
	// Non-identity, non-unit q0 ensures returning identity (v0.8.0 bug) would fail RED.
	q0 := QuatXYZW{X: 1.5, Y: -3.0, Z: 2.0, W: 4.5}
	q1 := EulerYXZIntrinsicToQuat(Vec3{X: 0.4, Y: -0.8, Z: 0.2})
	want := QuatNormalize(q0)
	if want == (QuatXYZW{W: 1}) {
		t.Fatal("test setup error: q0 must be non-identity")
	}
	for _, badT := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		got := QuatSlerp(q0, q1, badT)
		assertQuatNear(t, "QuatSlerp_non_finite_t", got, want, tolF64)
	}
}

func TestZeroAllocations_V28HotPaths(t *testing.T) {
	q0 := EulerYXZIntrinsicToQuat(Vec3{X: -0.5676, Y: 1.2870, Z: 0.7194})
	q1 := EulerYXZIntrinsicToQuat(Vec3{X: 0.31, Y: -0.82, Z: 0.44})
	phi := Vec3{X: 0.12, Y: -0.34, Z: 0.22}
	origEcef := Wgs84LlaToEcef(37.7749, -122.4194, 50.0)
	tgtEcef := Wgs84LlaToEcef(37.8749, -122.3194, 150.0)
	seq := []QuatXYZW{q0, {X: -q1.X, Y: -q1.Y, Z: -q1.Z, W: -q1.W}, q0}

	var sink float64
	checkZeroAlloc := func(name string, fn func()) {
		t.Helper()
		allocs := testing.AllocsPerRun(100, fn)
		if allocs != 0 {
			t.Fatalf("%s allocated %.2f times/op, want 0 allocs/op", name, allocs)
		}
	}

	checkZeroAlloc("AllPresetsV28", func() {
		ps := AllPresetsV28()
		sink += float64(len(ps[13]))
	})
	checkZeroAlloc("Wgs84LlaToEcef", func() {
		v := Wgs84LlaToEcef(37.7749, -122.4194, 50.0)
		sink += v.X + v.Y + v.Z
	})
	checkZeroAlloc("EcefToEnuCanonical", func() {
		v := EcefToEnuCanonical(tgtEcef, origEcef, 37.7749, -122.4194)
		sink += v.X + v.Y + v.Z
	})
	checkZeroAlloc("Wgs84ToCanonicalEnu", func() {
		v := Wgs84ToCanonicalEnu(37.8749, -122.3194, 150.0, 37.7749, -122.4194, 50.0)
		sink += v.X + v.Y + v.Z
	})
	checkZeroAlloc("NedToCanonical", func() {
		v := NedToCanonical(Vec3{X: 1, Y: 2, Z: 3})
		sink += v.X + v.Y + v.Z
	})
	checkZeroAlloc("QuatMirrorYZ", func() {
		q := QuatMirrorYZ(q0)
		sink += q.X + q.Y + q.Z + q.W
	})
	checkZeroAlloc("UnwrapQuatSequenceInPlace", func() {
		UnwrapQuatSequenceInPlace(seq)
		sink += seq[1].W
	})
	checkZeroAlloc("So3ExpQuat", func() {
		q := So3ExpQuat(phi)
		sink += q.W
	})
	checkZeroAlloc("So3LogQuat", func() {
		v := So3LogQuat(q0)
		sink += v.X + v.Y + v.Z
	})
	checkZeroAlloc("So3ExpRight", func() {
		q := So3ExpRight(q0, phi)
		sink += q.W
	})
	checkZeroAlloc("So3LogRight", func() {
		v := So3LogRight(q0, q1)
		sink += v.X + v.Y + v.Z
	})
	checkZeroAlloc("So3ExpWorld", func() {
		q := So3ExpWorld(q0, phi)
		sink += q.W
	})
	checkZeroAlloc("So3LogWorld", func() {
		v := So3LogWorld(q0, q1)
		sink += v.X + v.Y + v.Z
	})
	checkZeroAlloc("DecodeBC5NormalTangent", func() {
		v := DecodeBC5NormalTangent(0.3, 0.4, true)
		sink += v.X + v.Y + v.Z
	})
	if math.IsNaN(sink) {
		t.Fatal("unexpected NaN sink")
	}
}
