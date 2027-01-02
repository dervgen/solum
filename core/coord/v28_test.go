package coord

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

type goldenV28 struct {
	SchemaVersion           string                         `json:"schema_version"`
	ContractID              string                         `json:"contract_id"`
	AlignedContract         string                         `json:"aligned_contract"`
	AlignedBaseGolden       string                         `json:"aligned_base_golden"`
	ExtendedDCCPresets4Case map[string]goldenV28PresetCase `json:"extended_dcc_presets_4_cases"`
	INV09To14               goldenV28Invariants            `json:"INV_09_to_14_cases"`
}

type goldenV28PresetCase struct {
	goldenPresetCase
	ExtrinsicsKind       string  `json:"extrinsics_kind"`
	VectorMul            string  `json:"vector_mul"`
	VDBVoxelCenterOffset float64 `json:"vdb_voxel_center_offset"`
}

type goldenV28Invariants struct {
	INV09SHPhase struct {
		PhaseConvention          string `json:"phase_convention"`
		CondonShortleyIncluded   bool   `json:"condon_shortley_phase_included"`
		OddMSignFlipIndices      []int  `json:"odd_m_sign_flip_indices_l0_to_l3"`
		ReflectionOddBandIndices []int  `json:"reflection_odd_band_indices_l1_l3"`
	} `json:"INV_09_sh_phase_conversion"`
	INV10Ambix struct {
		BasisMatrix        [3][3]float64 `json:"basis_matrix"`
		Det                float64       `json:"det"`
		FrontAmbix         [3]float64    `json:"front_ambix"`
		ExpectedFrontCanon [3]float64    `json:"expected_front_canonical"`
		LeftAmbix          [3]float64    `json:"left_ambix"`
		ExpectedLeftCanon  [3]float64    `json:"expected_left_canonical"`
		UpAmbix            [3]float64    `json:"up_ambix"`
		ExpectedUpCanon    [3]float64    `json:"expected_up_canonical"`
	} `json:"INV_10_ambix_to_canonical"`
	INV11WGS84 struct {
		SemiMajorAxisM        float64       `json:"semi_major_axis_m"`
		InverseFlattening     float64       `json:"inverse_flattening"`
		ENUToCanonicalBasis   [3][3]float64 `json:"enu_to_canonical_basis"`
		PolarTangentBasisRule string        `json:"polar_tangent_basis_rule"`
		Cases                 []struct {
			Name          string     `json:"name"`
			LatDeg        float64    `json:"lat_deg"`
			LonDeg        float64    `json:"lon_deg"`
			AltM          float64    `json:"alt_m"`
			ExpectedEcefM [3]float64 `json:"expected_ecef_m"`
		} `json:"cases"`
		PolarENUCase struct {
			Name                  string     `json:"name"`
			OriginLatDeg          float64    `json:"origin_lat_deg"`
			OriginLonDeg          float64    `json:"origin_lon_deg"`
			OriginAltM            float64    `json:"origin_alt_m"`
			OriginEcefM           [3]float64 `json:"origin_ecef_m"`
			TargetEcefM           [3]float64 `json:"target_ecef_m"`
			ExpectedCanonicalENUM [3]float64 `json:"expected_canonical_enu_m"`
		} `json:"polar_enu_case"`
		NonPolar1000kmCase struct {
			Name                  string     `json:"name"`
			OriginLatDeg          float64    `json:"origin_lat_deg"`
			OriginLonDeg          float64    `json:"origin_lon_deg"`
			OriginAltM            float64    `json:"origin_alt_m"`
			TargetLatDeg          float64    `json:"target_lat_deg"`
			TargetLonDeg          float64    `json:"target_lon_deg"`
			TargetAltM            float64    `json:"target_alt_m"`
			ExpectedCanonicalENUM [3]float64 `json:"expected_canonical_enu_m"`
		} `json:"non_polar_1000km_case"`
	} `json:"INV_11_wgs84_ecef_enu"`
	INV12MirrorUnwrap struct {
		InputQuatWXYZ        [4]float64   `json:"input_quat_wxyz"`
		ExpectedMirroredWXYZ [4]float64   `json:"expected_mirrored_wxyz"`
		SequenceRawXYZW      [][4]float64 `json:"sequence_raw_xyzw"`
		ExpectedUnwrapped    [][4]float64 `json:"expected_unwrapped_xyzw"`
	} `json:"INV_12_yz_mirror_and_quat_unwrap"`
	INV13SO3Covariant struct {
		SmallAnglePhi                [3]float64    `json:"small_angle_phi"`
		ExpectedSmallAngleQuatXYZW   [4]float64    `json:"expected_small_angle_quat_xyzw"`
		ScaleMatrixDiag              [3]float64    `json:"scale_matrix_diag"`
		GradY                        [3]float64    `json:"grad_y"`
		ExpectedCovariantGradX       [3]float64    `json:"expected_covariant_grad_x"`
		NonSymmetricMatrixRows       [3][3]float64 `json:"non_symmetric_matrix_rows"`
		ExpectedNonSymCovariantGradX [3]float64    `json:"expected_non_symmetric_covariant_grad_x"`
		SE3RightPerturbationCase     struct {
			Rho                 [3]float64 `json:"rho"`
			Phi                 [3]float64 `json:"phi"`
			ExpectedQuatXYZW    [4]float64 `json:"expected_quat_xyzw"`
			ExpectedTranslation [3]float64 `json:"expected_translation"`
		} `json:"se3_right_perturbation_case"`
	} `json:"INV_13_so3_and_covariant_pullback"`
	INV14SafeBC5 struct {
		CasesInputDomain      string `json:"cases_input_domain"`
		UnormCasesInputDomain string `json:"unorm_cases_input_domain"`
		Cases                 []struct {
			Name        string     `json:"name"`
			XY          [2]float64 `json:"xy"`
			ExpectedXYZ [3]float64 `json:"expected_xyz"`
		} `json:"cases"`
		UnormCases []struct {
			Name        string     `json:"name"`
			RGUnorm     [2]float64 `json:"rg_unorm"`
			FlipGreen   bool       `json:"flip_green"`
			ExpectedXYZ [3]float64 `json:"expected_xyz"`
		} `json:"unorm_cases"`
	} `json:"INV_14_safe_bc5_normal"`
}

func loadGoldenV28(t *testing.T) goldenV28 {
	t.Helper()
	testdataPath := filepath.Join("testdata", "coordinate_parity_vectors_v2_8.v1.json")
	raw, err := os.ReadFile(testdataPath)
	if err != nil {
		t.Fatalf("read golden v2.8 fixture %s: %v", testdataPath, err)
	}
	// If sibling all-overview exists in local monorepo workspace, verify testdata stays locked in sync.
	siblingPath := filepath.Join("..", "..", "..", "all-overview", "schemas", "golden", "coordinate_parity_vectors_v2_8.v1.json")
	if siblingRaw, sErr := os.ReadFile(siblingPath); sErr == nil {
		if !bytes.Equal(raw, siblingRaw) {
			t.Fatalf("testdata golden v2.8 fixture diverged from %s", siblingPath)
		}
	}
	var g goldenV28
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("unmarshal golden v2.8: %v", err)
	}
	if g.ContractID != "DERVGEN-COORD-PARITY-V2-8-EXTENDED" {
		t.Fatalf("unexpected v2.8 contract_id %q", g.ContractID)
	}
	return g
}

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
	checkZeroAlloc("DecodeBC5NormalSigned", func() {
		v := DecodeBC5NormalSigned(0.3, 0.4, true)
		sink += v.X + v.Y + v.Z
	})
	checkZeroAlloc("DecodeBC5NormalUnorm", func() {
		v := DecodeBC5NormalUnorm(0.65, 0.3, true)
		sink += v.X + v.Y + v.Z
	})
	rho := Vec3{X: 1.25, Y: -0.5, Z: 0.75}
	tf0 := Se3Transform{Rot: q0, Trans: Vec3{X: 1, Y: -2, Z: 3}}
	tf1 := Se3Transform{Rot: q1, Trans: Vec3{X: -4, Y: 5, Z: -6}}
	checkZeroAlloc("Se3Exp", func() {
		tf := Se3Exp(rho, phi)
		sink += tf.Rot.W + tf.Trans.X
	})
	checkZeroAlloc("Se3Log", func() {
		r, p := Se3Log(tf0)
		sink += r.X + p.Z
	})
	checkZeroAlloc("Se3ExpRight", func() {
		tf := Se3ExpRight(tf0, rho, phi)
		sink += tf.Rot.W + tf.Trans.Y
	})
	checkZeroAlloc("Se3LogRight", func() {
		r, p := Se3LogRight(tf0, tf1)
		sink += r.Y + p.X
	})
	checkZeroAlloc("Se3ExpWorld", func() {
		tf := Se3ExpWorld(tf0, rho, phi)
		sink += tf.Rot.W + tf.Trans.Z
	})
	checkZeroAlloc("Se3LogWorld", func() {
		r, p := Se3LogWorld(tf0, tf1)
		sink += r.Z + p.Y
	})
	rW2C := QuatToMat3(q0)
	tW2C := Vec3{X: 1.5, Y: -2.25, Z: 3.75}
	checkZeroAlloc("ColmapW2CToCanonicalC2W", func() {
		m := ColmapW2CToCanonicalC2W(rW2C, tW2C)
		sink += m[0] + m[12] + m[13] + m[14]
	})
	checkZeroAlloc("ColmapToCanonicalC2W", func() {
		m := ColmapToCanonicalC2W(rW2C, tW2C, ExtrinsicsCameraToWorld)
		sink += m[0] + m[12] + m[13] + m[14]
	})
	if math.IsNaN(sink) {
		t.Fatal("unexpected NaN sink")
	}
}

func TestGoldenV28_ExtendedDCCPresets_And_INV09To14(t *testing.T) {
	gBase := loadGoldenV2(t)
	g28 := loadGoldenV28(t)

	prim := gBase.CanonicalPrimitives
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

	// 1. All 4 extended DCC presets directly from golden v2.8 JSON.
	if len(g28.ExtendedDCCPresets4Case) != 4 {
		t.Fatalf("expected 4 extended DCC presets in golden v2.8, got %d", len(g28.ExtendedDCCPresets4Case))
	}
	extPresets := []Preset{
		PresetMayaRHYUpCm,
		PresetHoudiniRHYUpRowVec,
		PresetThreeDsMaxRHZUpInch,
		PresetColmapOpenCVW2C,
	}
	for _, preset := range extPresets {
		tc, ok := g28.ExtendedDCCPresets4Case[string(preset)]
		if !ok {
			t.Fatalf("missing extended preset %q in golden v2.8", preset)
		}
		t.Run("preset/"+string(preset), func(t *testing.T) {
			err := WithCoordSystem(preset, func(bt BasisTransform) error {
				assertMat3Near(t, "to_canonical_basis", bt.ToCanonicalBasis, mat3FromRows(tc.ToCanonicalBasis), tolF64)
				if !almostEqualTol(bt.Det, tc.Det, tolF64) {
					t.Fatalf("Det = %v, want %v", bt.Det, tc.Det)
				}
				if !almostEqualTol(bt.MetersPerUnit, tc.MetersPerUnit, tolF64) {
					t.Fatalf("MetersPerUnit = %v, want %v", bt.MetersPerUnit, tc.MetersPerUnit)
				}
				if bt.FlipsWinding != tc.FlipsWinding ||
					bt.FlipsUvV != tc.FlipsUvV ||
					bt.FlipsTangentW != tc.FlipsTangentW ||
					bt.FlipsNormalG != tc.FlipsNormalG {
					t.Fatalf("flags mismatch: got (%v,%v,%v,%v) want (%v,%v,%v,%v)",
						bt.FlipsWinding, bt.FlipsUvV, bt.FlipsTangentW, bt.FlipsNormalG,
						tc.FlipsWinding, tc.FlipsUvV, tc.FlipsTangentW, tc.FlipsNormalG)
				}
				if tc.ExtrinsicsKind != "" && bt.ExtrinsicsKind.String() != tc.ExtrinsicsKind {
					t.Fatalf("ExtrinsicsKind = %q, want %q", bt.ExtrinsicsKind, tc.ExtrinsicsKind)
				}

				gotPt := bt.FromCanonicalPoint(canPt)
				assertVec3Near(t, "point_in_preset", gotPt, vec3FromArr(tc.PointInPreset), tolF64)
				assertVec3Near(t, "point_to_canon", bt.ToCanonicalPoint(gotPt), canPt, tolF64)

				gotDir := bt.FromCanonicalDirection(canDir)
				assertVec3Near(t, "direction_in_preset", gotDir, vec3FromArr(tc.DirectionInPreset), tolF64)
				assertVec3Near(t, "direction_to_canon", bt.ToCanonicalDirection(gotDir), canDir, tolF64)

				gotQuat := bt.FromCanonicalQuaternionXYZW(canQuat)
				assertQuatNear(t, "quat_neg_hemisphere_in_preset", gotQuat, quatFromArr(tc.QuatNegHemisphereInPreset), tolF64)
				assertQuatNear(t, "quat_to_canon", bt.ToCanonicalQuaternionXYZW(gotQuat), canQuat, tolF64)

				gotDQDT := bt.FromCanonicalQuaternionXYZW(canDQDT)
				assertQuatNear(t, "cubicspline_dq_dt_in_preset", gotDQDT, quatFromArr(tc.CubicSplineDQDTInPreset), tolF64)
				assertQuatNear(t, "dqdt_to_canon", bt.ToCanonicalQuaternionXYZW(gotDQDT), canDQDT, tolF64)

				gotNorm := bt.FromCanonicalNormal(canNorm)
				assertVec3Near(t, "normal_in_preset", gotNorm, vec3FromArr(tc.NormalInPreset), tolF64)
				assertVec3Near(t, "normal_to_canon", bt.ToCanonicalNormal(gotNorm), canNorm, tolF64)

				gotTan := bt.FromCanonicalTangent(canTan)
				assertVec4Near(t, "tangent_in_preset", gotTan, vec4FromArr(tc.TangentInPreset), tolF64)
				assertVec4Near(t, "tangent_to_canon", bt.ToCanonicalTangent(gotTan), canTan, tolF64)

				mesh := MeshBuffers{
					Positions: append([]Vec3(nil), canTetVerts...),
					Indices:   append([]uint32(nil), canTetIndices...),
				}
				if cErr := bt.ConvertMeshFromCanonical(&mesh); cErr != nil {
					t.Fatalf("ConvertMeshFromCanonical: %v", cErr)
				}
				for i, wantV := range tc.TetrahedronVerticesInPreset {
					assertVec3Near(t, "tet_vertex_in_preset", mesh.Positions[i], vec3FromArr(wantV), tolF64)
				}
				wantIdx := flattenIndices(tc.TetrahedronIndicesInPreset)
				for i := range wantIdx {
					if mesh.Indices[i] != wantIdx[i] {
						t.Fatalf("tet_index[%d] = %d, want %d", i, mesh.Indices[i], wantIdx[i])
					}
				}
				if cErr := bt.ConvertMeshToCanonical(&mesh); cErr != nil {
					t.Fatalf("ConvertMeshToCanonical: %v", cErr)
				}
				if vol := SignedVolume(mesh.Positions, mesh.Indices); !almostEqualTol(vol, prim.G4TetrahedronSignedVol, tolF64) {
					t.Fatalf("roundtrip signed volume = %v, want %v", vol, prim.G4TetrahedronSignedVol)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("WithCoordSystem(%q): %v", preset, err)
			}
		})
	}

	// 2. INV-09: SH phase conversion index parity (ACN order l=0..3).
	t.Run("INV_09_sh_phase_conversion", func(t *testing.T) {
		inv09 := g28.INV09To14.INV09SHPhase
		if inv09.PhaseConvention != "NoCondonShortley_OrthonormalRealSH" || inv09.CondonShortleyIncluded {
			t.Fatalf("unexpected SH phase convention: %+v", inv09)
		}
		var oddM, oddBand []int
		for l := range 4 {
			for m := -l; m <= l; m++ {
				idx := l*l + l + m
				absM := m
				if absM < 0 {
					absM = -absM
				}
				if absM%2 == 1 {
					oddM = append(oddM, idx)
				}
				if l%2 == 1 {
					oddBand = append(oddBand, idx)
				}
			}
		}
		if len(oddM) != len(inv09.OddMSignFlipIndices) {
			t.Fatalf("odd_m index count = %d, want %d", len(oddM), len(inv09.OddMSignFlipIndices))
		}
		for i := range oddM {
			if oddM[i] != inv09.OddMSignFlipIndices[i] {
				t.Fatalf("odd_m[%d] = %d, want %d", i, oddM[i], inv09.OddMSignFlipIndices[i])
			}
		}
		if len(oddBand) != len(inv09.ReflectionOddBandIndices) {
			t.Fatalf("odd_band index count = %d, want %d", len(oddBand), len(inv09.ReflectionOddBandIndices))
		}
		for i := range oddBand {
			if oddBand[i] != inv09.ReflectionOddBandIndices[i] {
				t.Fatalf("odd_band[%d] = %d, want %d", i, oddBand[i], inv09.ReflectionOddBandIndices[i])
			}
		}
	})

	// 3. INV-10: AmbiX (+X Front, +Y Left, +Z Up) to Canonical (+X Right, +Y Up, -Z Forward).
	t.Run("INV_10_ambix_to_canonical", func(t *testing.T) {
		inv10 := g28.INV09To14.INV10Ambix
		m := mat3FromRows(inv10.BasisMatrix)
		if !almostEqualTol(m.Det(), inv10.Det, tolF64) {
			t.Fatalf("AmbiX basis det = %v, want %v", m.Det(), inv10.Det)
		}
		assertVec3Near(t, "ambix_front", m.MulVec3(vec3FromArr(inv10.FrontAmbix)), vec3FromArr(inv10.ExpectedFrontCanon), tolF64)
		assertVec3Near(t, "ambix_left", m.MulVec3(vec3FromArr(inv10.LeftAmbix)), vec3FromArr(inv10.ExpectedLeftCanon), tolF64)
		assertVec3Near(t, "ambix_up", m.MulVec3(vec3FromArr(inv10.UpAmbix)), vec3FromArr(inv10.ExpectedUpCanon), tolF64)
	})

	// 4. INV-11: WGS84 ECEF / ENU (equator, polar guard 89.95 deg 1000 km, non-polar 1000 km).
	t.Run("INV_11_wgs84_ecef_enu", func(t *testing.T) {
		inv11 := g28.INV09To14.INV11WGS84
		if inv11.SemiMajorAxisM != WGS84SemiMajorAxisM || inv11.InverseFlattening != WGS84InverseFlattening {
			t.Fatalf("WGS84 ellipsoid constants mismatch")
		}
		enuBasis := mat3FromRows(inv11.ENUToCanonicalBasis)
		if !almostEqualTol(enuBasis.Det(), 1.0, tolF64) {
			t.Fatalf("ENU->Canonical det = %v, want +1", enuBasis.Det())
		}
		for _, tc := range inv11.Cases {
			got := Wgs84LlaToEcef(tc.LatDeg, tc.LonDeg, tc.AltM)
			assertVec3Near(t, "lla_to_ecef/"+tc.Name, got, vec3FromArr(tc.ExpectedEcefM), 1e-9)
		}

		// Polar ENU parity against canonical Gram-Schmidt tangent basis (REV-425R-02).
		pc := inv11.PolarENUCase
		gotOrigin := Wgs84LlaToEcef(pc.OriginLatDeg, pc.OriginLonDeg, pc.OriginAltM)
		assertVec3Near(t, "polar_origin_ecef", gotOrigin, vec3FromArr(pc.OriginEcefM), 1e-9)
		gotPolarENU := EcefToEnuCanonical(vec3FromArr(pc.TargetEcefM), vec3FromArr(pc.OriginEcefM), pc.OriginLatDeg, pc.OriginLonDeg)
		assertVec3Near(t, "polar_enu_case/"+pc.Name, gotPolarENU, vec3FromArr(pc.ExpectedCanonicalENUM), 1e-9)

		// Non-polar 1000 km ENU parity.
		npc := inv11.NonPolar1000kmCase
		gotNonPolar := Wgs84ToCanonicalEnu(npc.TargetLatDeg, npc.TargetLonDeg, npc.TargetAltM, npc.OriginLatDeg, npc.OriginLonDeg, npc.OriginAltM)
		assertVec3Near(t, "non_polar_1000km/"+npc.Name, gotNonPolar, vec3FromArr(npc.ExpectedCanonicalENUM), 1e-9)
	})

	// 5. INV-12: YZ mirror and quaternion unwrap from golden v2.8 JSON.
	t.Run("INV_12_yz_mirror_and_quat_unwrap", func(t *testing.T) {
		inv12 := g28.INV09To14.INV12MirrorUnwrap
		inQ := QuatXYZW{
			X: inv12.InputQuatWXYZ[1],
			Y: inv12.InputQuatWXYZ[2],
			Z: inv12.InputQuatWXYZ[3],
			W: inv12.InputQuatWXYZ[0],
		}
		wantMirrored := QuatXYZW{
			X: inv12.ExpectedMirroredWXYZ[1],
			Y: inv12.ExpectedMirroredWXYZ[2],
			Z: inv12.ExpectedMirroredWXYZ[3],
			W: inv12.ExpectedMirroredWXYZ[0],
		}
		assertQuatNear(t, "golden_quat_mirror_yz", QuatMirrorYZ(inQ), wantMirrored, tolF64)

		seq := make([]QuatXYZW, len(inv12.SequenceRawXYZW))
		for i, a := range inv12.SequenceRawXYZW {
			seq[i] = quatFromArr(a)
		}
		unwrapped := UnwrapQuatSequence(seq)
		for i, wantArr := range inv12.ExpectedUnwrapped {
			assertQuatNear(t, "golden_quat_unwrap", unwrapped[i], quatFromArr(wantArr), tolF64)
		}
	})

	// 6. INV-13: SO(3) small-angle, covariant pullback, and SE(3) right perturbation (REV-425R-13).
	t.Run("INV_13_so3_covariant_and_se3", func(t *testing.T) {
		inv13 := g28.INV09To14.INV13SO3Covariant
		phiSmall := vec3FromArr(inv13.SmallAnglePhi)
		gotSmallQ := So3ExpQuat(phiSmall)
		assertQuatNear(t, "small_angle_so3_exp", gotSmallQ, quatFromArr(inv13.ExpectedSmallAngleQuatXYZW), tolF64)
		assertVec3Near(t, "small_angle_so3_log", So3LogQuat(gotSmallQ), phiSmall, tolF64)

		// Covariant gradient pullback: grad_x = M^T * grad_y.
		gradY := vec3FromArr(inv13.GradY)
		scaleM := Mat3{
			inv13.ScaleMatrixDiag[0], 0, 0,
			0, inv13.ScaleMatrixDiag[1], 0,
			0, 0, inv13.ScaleMatrixDiag[2],
		}
		assertVec3Near(t, "covariant_grad_scale", scaleM.Transpose().MulVec3(gradY), vec3FromArr(inv13.ExpectedCovariantGradX), tolF64)
		nonSymM := mat3FromRows(inv13.NonSymmetricMatrixRows)
		assertVec3Near(t, "covariant_grad_nonsym", nonSymM.Transpose().MulVec3(gradY), vec3FromArr(inv13.ExpectedNonSymCovariantGradX), tolF64)

		// SE(3) Exp / Log parity against golden se3_right_perturbation_case.
		se3c := inv13.SE3RightPerturbationCase
		rho := vec3FromArr(se3c.Rho)
		phi := vec3FromArr(se3c.Phi)
		gotSE3 := Se3Exp(rho, phi)
		assertQuatNear(t, "se3_exp_quat", gotSE3.Rot, quatFromArr(se3c.ExpectedQuatXYZW), tolF64)
		assertVec3Near(t, "se3_exp_trans", gotSE3.Trans, vec3FromArr(se3c.ExpectedTranslation), tolF64)

		rtRho, rtPhi := Se3Log(gotSE3)
		assertVec3Near(t, "se3_log_rho", rtRho, rho, tolF64)
		assertVec3Near(t, "se3_log_phi", rtPhi, phi, tolF64)
	})

	// 7. INV-14: Safe BC5 normal decode across both SNORM and UNORM domains (REV-425R-01).
	t.Run("INV_14_safe_bc5_normal", func(t *testing.T) {
		inv14 := g28.INV09To14.INV14SafeBC5
		if inv14.CasesInputDomain != "snorm_minus1_to_1" || inv14.UnormCasesInputDomain != "unorm_0_to_1" {
			t.Fatalf("unexpected BC5 domain tags: snorm=%q unorm=%q", inv14.CasesInputDomain, inv14.UnormCasesInputDomain)
		}
		for _, tc := range inv14.Cases {
			want := vec3FromArr(tc.ExpectedXYZ)
			assertVec3Near(t, "bc5_signed/"+tc.Name, DecodeBC5NormalSigned(tc.XY[0], tc.XY[1], false), want, tolF64)
			assertVec3Near(t, "bc5_compat/"+tc.Name, DecodeBC5NormalTangent(tc.XY[0], tc.XY[1], false), want, tolF64)
		}
		for _, tc := range inv14.UnormCases {
			want := vec3FromArr(tc.ExpectedXYZ)
			assertVec3Near(t, "bc5_unorm/"+tc.Name, DecodeBC5NormalUnorm(tc.RGUnorm[0], tc.RGUnorm[1], tc.FlipGreen), want, tolF64)
		}
		// Non-finite fail-closed checks on explicit helpers.
		assertVec3Near(t, "bc5_signed_nan", DecodeBC5NormalSigned(math.NaN(), 0, false), Vec3{Z: 1}, tolF64)
		assertVec3Near(t, "bc5_unorm_nan", DecodeBC5NormalUnorm(math.NaN(), 0.5, false), Vec3{Z: 1}, tolF64)
		assertVec3Near(t, "bc5_unorm_inf", DecodeBC5NormalUnorm(0.5, math.Inf(-1), true), Vec3{Z: 1}, tolF64)
	})
}

func TestV28_Se3LieGroup_RoundTrip_RightWorld_And_SmallAngle_REV425R13(t *testing.T) {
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
	rho := Vec3{X: 1.25, Y: -0.5, Z: 0.75}
	baseTf := Se3Transform{
		Rot:   EulerYXZIntrinsicToQuat(Vec3{X: -0.5676, Y: 1.2870, Z: 0.7194}),
		Trans: Vec3{X: 3.2, Y: -1.4, Z: 5.8},
	}

	for _, angle := range angles {
		phi := Vec3{X: axis.X * angle, Y: axis.Y * angle, Z: axis.Z * angle}

		tf := Se3Exp(rho, phi)
		if !isFiniteSe3(tf) {
			t.Fatalf("Se3Exp(angle=%g) non-finite: %+v", angle, tf)
		}
		gotRho, gotPhi := Se3Log(tf)
		assertVec3Near(t, "Se3Log(Se3Exp).rho", gotRho, rho, tolF64)
		assertVec3Near(t, "Se3Log(Se3Exp).phi", gotPhi, phi, tolF64)

		// Negative-hemisphere double cover must map to identical twist.
		negTf := Se3Transform{
			Rot:   Quat{X: -tf.Rot.X, Y: -tf.Rot.Y, Z: -tf.Rot.Z, W: -tf.Rot.W},
			Trans: tf.Trans,
		}
		negRho, negPhi := Se3Log(negTf)
		assertVec3Near(t, "Se3Log(-q).rho", negRho, rho, tolF64)
		assertVec3Near(t, "Se3Log(-q).phi", negPhi, phi, tolF64)

		// Right (body-frame) perturbation round-trip and Mat4 composition parity.
		tfRight := Se3ExpRight(baseTf, rho, phi)
		assertMat4Near(t, "se3_right_mat4", tfRight.ToMat4(), baseTf.ToMat4().Mul(tf.ToMat4()))
		rRho, rPhi := Se3LogRight(baseTf, tfRight)
		assertVec3Near(t, "Se3LogRight.rho", rRho, rho, tolF64)
		assertVec3Near(t, "Se3LogRight.phi", rPhi, phi, tolF64)

		// World (left-frame) perturbation round-trip and Mat4 composition parity.
		tfWorld := Se3ExpWorld(baseTf, rho, phi)
		assertMat4Near(t, "se3_world_mat4", tfWorld.ToMat4(), tf.ToMat4().Mul(baseTf.ToMat4()))
		wRho, wPhi := Se3LogWorld(baseTf, tfWorld)
		assertVec3Near(t, "Se3LogWorld.rho", wRho, rho, tolF64)
		assertVec3Near(t, "Se3LogWorld.phi", wPhi, phi, tolF64)
	}

	// Inverse identity check.
	assertMat4Near(t, "se3_mul_inv", baseTf.Mul(baseTf.Inverse()).ToMat4(), mat4Identity())
	assertMat4Near(t, "se3_inv_mul", baseTf.Inverse().Mul(baseTf).ToMat4(), mat4Identity())

	// Non-finite fail-closed checks.
	if got := Se3Exp(Vec3{X: math.NaN()}, Vec3{}); got != Se3Identity() {
		t.Fatalf("Se3Exp(NaN rho) = %+v, want identity", got)
	}
	if got := Se3Exp(rho, Vec3{Y: math.Inf(1)}); got != Se3Identity() {
		t.Fatalf("Se3Exp(Inf phi) = %+v, want identity", got)
	}
	if r, p := Se3Log(Se3Transform{Rot: Quat{W: math.NaN()}, Trans: rho}); r != (Vec3{}) || p != (Vec3{}) {
		t.Fatalf("Se3Log(NaN) = (%+v, %+v), want zero", r, p)
	}
	if got := Se3ExpRight(baseTf, Vec3{X: math.NaN()}, Vec3{}); got.Trans != baseTf.Trans {
		t.Fatalf("Se3ExpRight(NaN rho) did not preserve baseTf")
	}
	if got := Se3ExpWorld(Se3Transform{Rot: Quat{X: math.Inf(1)}}, rho, Vec3{}); got != Se3Identity() {
		t.Fatalf("Se3ExpWorld(Inf tf) = %+v, want identity", got)
	}
	if r, p := Se3LogRight(Se3Transform{Trans: Vec3{Z: math.NaN()}}, baseTf); r != (Vec3{}) || p != (Vec3{}) {
		t.Fatalf("Se3LogRight(NaN) = (%+v, %+v), want zero", r, p)
	}
	if r, p := Se3LogWorld(baseTf, Se3Transform{Trans: Vec3{X: math.Inf(-1)}}); r != (Vec3{}) || p != (Vec3{}) {
		t.Fatalf("Se3LogWorld(Inf) = (%+v, %+v), want zero", r, p)
	}
}

func TestV28_ColmapW2CToCanonicalC2W_REV425R20(t *testing.T) {
	// Cross-verify against G5 rolled & pitched camera from golden v2:
	// G5 ExpectedOpenCVRRowMaj & ExpectedOpenCVT are the OpenCV W2C extrinsics of the canonical camera.
	// ColmapW2CToCanonicalC2W must invert W2C -> C2W and recover exact Canonical C2W = view^-1!
	g := loadGoldenV2(t)
	g5 := g.G5RolledPitchedCamera
	view, right, camUp, fwd := LookAtRH(vec3FromArr(g5.Eye), vec3FromArr(g5.Target), vec3FromArr(g5.Up))

	rW2C := mat3FromRows(g5.ExpectedOpenCVRRowMaj)
	tW2C := vec3FromArr(g5.ExpectedOpenCVT)
	c2w := ColmapW2CToCanonicalC2W(rW2C, tW2C)

	// view * c2w == I_4 and c2w * view == I_4
	assertMat4Near(t, "view_mul_c2w", view.Mul(c2w), mat4Identity())
	assertMat4Near(t, "c2w_mul_view", c2w.Mul(view), mat4Identity())

	// Columns of Canonical C2W must match [right, camUp, -fwd, eye].
	assertVec3Near(t, "c2w_col0_right", Vec3{X: c2w[0], Y: c2w[1], Z: c2w[2]}, right, tolF64)
	assertVec3Near(t, "c2w_col1_up", Vec3{X: c2w[4], Y: c2w[5], Z: c2w[6]}, camUp, tolF64)
	assertVec3Near(t, "c2w_col2_back", Vec3{X: c2w[8], Y: c2w[9], Z: c2w[10]}, Vec3{X: -fwd.X, Y: -fwd.Y, Z: -fwd.Z}, tolF64)
	assertVec3Near(t, "c2w_col3_eye", Vec3{X: c2w[12], Y: c2w[13], Z: c2w[14]}, vec3FromArr(g5.Eye), tolF64)

	// Verify exact parity with BasisTransform(PresetColmapOpenCVW2C).ToCanonicalMat4 on OpenCV C2W.
	rC2WCV := rW2C.Transpose()
	rt := rC2WCV.MulVec3(tW2C)
	cCV := Vec3{X: -rt.X, Y: -rt.Y, Z: -rt.Z}
	c2wFromC2W := ColmapToCanonicalC2W(rC2WCV, cCV, ExtrinsicsCameraToWorld)
	assertMat4Near(t, "colmap_c2w_kind_parity", c2wFromC2W, c2w)

	btColmap, err := NewBasisTransformForPreset(PresetColmapOpenCVW2C)
	if err != nil {
		t.Fatalf("NewBasisTransformForPreset(ColmapOpenCV_W2C): %v", err)
	}
	c2wCVMat := Mat4{
		rC2WCV[0], rC2WCV[3], rC2WCV[6], 0,
		rC2WCV[1], rC2WCV[4], rC2WCV[7], 0,
		rC2WCV[2], rC2WCV[5], rC2WCV[8], 0,
		cCV.X, cCV.Y, cCV.Z, 1,
	}
	assertMat4Near(t, "basis_transform_parity", btColmap.ToCanonicalMat4(c2wCVMat), c2w)

	// Verify unnamed [9]float64 array is directly assignable to rW2C parameter.
	rawArr := [9]float64(rW2C)
	assertMat4Near(t, "raw_array_assignable", ColmapW2CToCanonicalC2W(rawArr, tW2C), c2w)

	// Non-finite fail-closed to identity Mat4.
	badR := rW2C
	badR[4] = math.NaN()
	assertMat4Near(t, "colmap_nan_r", ColmapW2CToCanonicalC2W(badR, tW2C), mat4Identity())
	assertMat4Near(t, "colmap_inf_t", ColmapW2CToCanonicalC2W(rW2C, Vec3{Y: math.Inf(1)}), mat4Identity())
}

func BenchmarkV28_GeodeticPolarAndBC5(b *testing.B) {
	orig := Wgs84LlaToEcef(89.95, 45.0, 100.0)
	tgt := Vec3{X: orig.X + 600_000.0, Y: orig.Y - 800_000.0, Z: orig.Z + 10_000.0}
	b.ReportAllocs()
	b.ResetTimer()
	var sink float64
	for range b.N {
		e := EcefToEnuCanonical(tgt, orig, 89.95, 45.0)
		n1 := DecodeBC5NormalSigned(0.3, -0.4, false)
		n2 := DecodeBC5NormalUnorm(0.65, 0.3, true)
		sink += e.X + n1.Z + n2.Y
	}
	if math.IsNaN(sink) {
		b.Fatal("unexpected NaN sink")
	}
}

func BenchmarkV28_Se3AndColmapHotPath(b *testing.B) {
	rho := Vec3{X: 1.25, Y: -0.5, Z: 0.75}
	phi := Vec3{X: 0.1, Y: -0.2, Z: 0.3}
	baseTf := Se3Transform{
		Rot:   EulerYXZIntrinsicToQuat(Vec3{X: -0.5676, Y: 1.2870, Z: 0.7194}),
		Trans: Vec3{X: 3.2, Y: -1.4, Z: 5.8},
	}
	rW2C := QuatToMat3(baseTf.Rot)
	tW2C := Vec3{X: 1.5, Y: -2.25, Z: 3.75}
	b.ReportAllocs()
	b.ResetTimer()
	var sink float64
	for range b.N {
		tf := Se3ExpRight(baseTf, rho, phi)
		r, p := Se3LogRight(baseTf, tf)
		m := ColmapW2CToCanonicalC2W(rW2C, tW2C)
		sink += r.X + p.Z + m[12] + m[13] + m[14]
	}
	if math.IsNaN(sink) {
		b.Fatal("unexpected NaN sink")
	}
}
