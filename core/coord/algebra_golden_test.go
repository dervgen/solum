package coord

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type algebraGoldenV1 struct {
	SchemaVersion string           `json:"schema_version"`
	ContractID    string           `json:"contract_id"`
	PlanID        string           `json:"plan_id"`
	Tolerances    goldenTolerances `json:"tolerances"`
	ALGInv01      algInv01Case     `json:"ALG_INV_01_oblique_trs_and_reflection_normal"`
	ALGInv02      algInv02Section  `json:"ALG_INV_02_euler_6x2_and_gimbal_lock"`
	ALGInv04      algInv04Section  `json:"ALG_INV_04_quat_from_vectors_180_and_zero_normalize"`
	ALGInv05      algInv05Section  `json:"ALG_INV_05_acos_clamp_and_slerp_poison_guard"`
	ALGInv07      algInv07Section  `json:"ALG_INV_07_external_yaw_conversion"`
}

type algInv01Case struct {
	CaseID                            string      `json:"case_id"`
	Translation                       [3]float64  `json:"translation"`
	RotationXYZW                      [4]float64  `json:"rotation_xyzw"`
	Scale                             [3]float64  `json:"scale"`
	ExpectedDet3                      float64     `json:"expected_det3"`
	ExpectedSignDet3                  int         `json:"expected_sign_det3"`
	ExpectedMat4ColMajor              [16]float64 `json:"expected_mat4_col_major"`
	ExpectedNormalMat3SignedCofColMaj [9]float64  `json:"expected_normal_mat3_signed_cofactor_col_major"`
	InputPoint                        [3]float64  `json:"input_point"`
	ExpectedWorldPoint                [3]float64  `json:"expected_world_point"`
	InputNormal                       [3]float64  `json:"input_normal"`
	ExpectedWorldNormal               [3]float64  `json:"expected_world_normal"`
}

type algInv02Section struct {
	Oblique6x2Cases []algInv02ObliqueCase `json:"oblique_6x2_cases"`
	GimbalLockCases []algInv02GimbalCase  `json:"gimbal_lock_cases"`
}

type algInv02ObliqueCase struct {
	CaseID                  string     `json:"case_id"`
	Order                   string     `json:"order"`
	Mode                    string     `json:"mode"`
	InputAnglesXYZRad       [3]float64 `json:"input_angles_xyz_rad"`
	ExpectedQuatXYZW        [4]float64 `json:"expected_quat_xyzw"`
	ExpectedRoundtripAngles [3]float64 `json:"expected_roundtrip_angles_xyz_rad"`
}

type algInv02GimbalCase struct {
	CaseID                  string     `json:"case_id"`
	Order                   string     `json:"order"`
	Mode                    string     `json:"mode"`
	InputAnglesXYZRad       [3]float64 `json:"input_angles_xyz_rad"`
	ExpectedQuatXYZW        [4]float64 `json:"expected_quat_xyzw"`
	ExpectedExtractedAngles [3]float64 `json:"expected_extracted_angles_xyz_rad"`
}

type algInv04Section struct {
	AntiparallelCases []struct {
		CaseID       string     `json:"case_id"`
		From         [3]float64 `json:"from"`
		To           [3]float64 `json:"to"`
		ExpectedW    float64    `json:"expected_w"`
		ExpectedNorm float64    `json:"expected_norm"`
	} `json:"antiparallel_cases"`
	GeneralObliqueCase struct {
		CaseID           string     `json:"case_id"`
		From             [3]float64 `json:"from"`
		To               [3]float64 `json:"to"`
		ExpectedQuatXYZW [4]float64 `json:"expected_quat_xyzw"`
	} `json:"general_oblique_case"`
	ZeroNormalizeCase struct {
		CaseID       string     `json:"case_id"`
		InputVec3    [3]float64 `json:"input_vec3"`
		ExpectedVec3 [3]float64 `json:"expected_vec3"`
	} `json:"zero_normalize_case"`
}

type algInv05Section struct {
	AcosDriftCases []struct {
		CaseID      string  `json:"case_id"`
		InputDot    float64 `json:"input_dot"`
		ExpectedRad float64 `json:"expected_rad"`
	} `json:"acos_drift_cases"`
	SlerpShortestArcCase struct {
		CaseID           string     `json:"case_id"`
		Q0XYZW           [4]float64 `json:"q0_xyzw"`
		Q1XYZW           [4]float64 `json:"q1_xyzw"`
		T                float64    `json:"t"`
		ExpectedQuatXYZW [4]float64 `json:"expected_quat_xyzw"`
	} `json:"slerp_shortest_arc_case"`
	SlerpPoisonCases []struct {
		CaseID                   string     `json:"case_id"`
		FaultKind                string     `json:"fault_kind"`
		HexF32BitPattern         string     `json:"hex_f32_bit_pattern"`
		ExpectedFallbackQuatXYZW [4]float64 `json:"expected_fallback_quat_xyzw"`
	} `json:"slerp_poison_cases"`
}

type algInv07Section struct {
	CaseID string `json:"case_id"`
	Cases  []struct {
		CaseID                     string  `json:"case_id"`
		Preset                     string  `json:"preset"`
		Handedness                 string  `json:"handedness"`
		Det                        float64 `json:"det"`
		SrcYawRad                  float64 `json:"src_yaw_rad"`
		ExpectedCanonicalYawRad    float64 `json:"expected_canonical_yaw_rad"`
		ExpectedRoundtripSrcYawRad float64 `json:"expected_roundtrip_src_yaw_rad"`
	} `json:"cases"`
}

func loadAlgebraGoldenV1(t *testing.T) algebraGoldenV1 {
	t.Helper()
	testdataPath := filepath.Join("testdata", "math_algebra_golden_vectors.v1.json")
	raw, err := os.ReadFile(testdataPath)
	if err != nil {
		t.Fatalf("read algebra golden v1 fixture %s: %v", testdataPath, err)
	}
	siblingPath := filepath.Join("..", "..", "..", "all-overview", "schemas", "golden", "math_algebra_golden_vectors.v1.json")
	if siblingRaw, sErr := os.ReadFile(siblingPath); sErr == nil {
		if !bytes.Equal(raw, siblingRaw) {
			t.Fatalf("testdata algebra golden fixture diverged from %s", siblingPath)
		}
	}
	var g algebraGoldenV1
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("unmarshal algebra golden v1: %v", err)
	}
	if g.ContractID != "DERVGEN-MATH-ALGEBRA-GOLDEN-V1" {
		t.Fatalf("unexpected contract_id %q", g.ContractID)
	}
	return g
}

func parseEulerOrder(t *testing.T, s string) EulerOrder {
	t.Helper()
	switch s {
	case "XYZ":
		return EulerXYZ
	case "XZY":
		return EulerXZY
	case "YXZ":
		return EulerYXZ
	case "YZX":
		return EulerYZX
	case "ZXY":
		return EulerZXY
	case "ZYX":
		return EulerZYX
	default:
		t.Fatalf("unknown EulerOrder %q", s)
		return EulerYXZ
	}
}

func parseEulerMode(t *testing.T, s string) EulerMode {
	t.Helper()
	switch s {
	case "Intrinsic":
		return EulerIntrinsic
	case "Extrinsic":
		return EulerExtrinsic
	default:
		t.Fatalf("unknown EulerMode %q", s)
		return EulerIntrinsic
	}
}

func mat3FromColMajorArr(c [9]float64) Mat3 {
	return Mat3{
		c[0], c[3], c[6],
		c[1], c[4], c[7],
		c[2], c[5], c[8],
	}
}

func assertMat3Near(t *testing.T, label string, got, want Mat3, tol float64) {
	t.Helper()
	for i := range 9 {
		if !almostEqualTol(got[i], want[i], tol) {
			t.Fatalf("%s[%d]: got %.17g, want %.17g (tol=%g)", label, i, got[i], want[i], tol)
		}
	}
}

func assertQuatSameRotation(t *testing.T, label string, got, want Quat, tol float64) {
	t.Helper()
	same := almostEqualTol(got.X, want.X, tol) &&
		almostEqualTol(got.Y, want.Y, tol) &&
		almostEqualTol(got.Z, want.Z, tol) &&
		almostEqualTol(got.W, want.W, tol)
	neg := almostEqualTol(got.X, -want.X, tol) &&
		almostEqualTol(got.Y, -want.Y, tol) &&
		almostEqualTol(got.Z, -want.Z, tol) &&
		almostEqualTol(got.W, -want.W, tol)
	if !same && !neg {
		t.Fatalf("%s: got %+v, want ±%+v (tol=%g)", label, got, want, tol)
	}
}

func quatNorm(q Quat) float64 {
	return math.Sqrt(q.X*q.X + q.Y*q.Y + q.Z*q.Z + q.W*q.W)
}

func decodeHexF32(t *testing.T, hexStr string) float64 {
	t.Helper()
	trimmed := strings.TrimPrefix(strings.TrimPrefix(hexStr, "0x"), "0X")
	bits, err := strconv.ParseUint(trimmed, 16, 32)
	if err != nil {
		t.Fatalf("parse hex f32 %q: %v", hexStr, err)
	}
	return float64(math.Float32frombits(uint32(bits)))
}

func TestAlgebraGoldenV1_ALG_INV_01_ObliqueTRSAndReflectionNormal(t *testing.T) {
	g := loadAlgebraGoldenV1(t)
	tol := g.Tolerances.Float64
	tc := g.ALGInv01

	m4 := Mat4FromTRS(vec3FromArr(tc.Translation), quatFromArr(tc.RotationXYZW), vec3FromArr(tc.Scale))
	assertMat4Near(t, tc.CaseID+"_mat4", m4, tc.ExpectedMat4ColMajor)

	m3 := m4.UpperMat3()
	det := m3.Det()
	if !almostEqualTol(det, tc.ExpectedDet3, tol) {
		t.Fatalf("%s det3 = %.17g, want %.17g", tc.CaseID, det, tc.ExpectedDet3)
	}
	if int(detSign(det)) != tc.ExpectedSignDet3 {
		t.Fatalf("%s sign(det3) = %v, want %d", tc.CaseID, detSign(det), tc.ExpectedSignDet3)
	}

	gotNormalMat := NormalMat3(m3)
	wantNormalMat := mat3FromColMajorArr(tc.ExpectedNormalMat3SignedCofColMaj)
	assertMat3Near(t, tc.CaseID+"_normal_mat3", gotNormalMat, wantNormalMat, tol)

	gotWorldPt := m4.TransformPoint(vec3FromArr(tc.InputPoint))
	assertVec3Near(t, tc.CaseID+"_world_point", gotWorldPt, vec3FromArr(tc.ExpectedWorldPoint), tol)

	inNormal := vec3FromArr(tc.InputNormal)
	wantWorldNormal := vec3FromArr(tc.ExpectedWorldNormal)
	assertVec3Near(t, tc.CaseID+"_world_normal_via_normalmat3", Normalize(gotNormalMat.MulVec3(inNormal)), wantWorldNormal, tol)
	assertVec3Near(t, tc.CaseID+"_world_normal_via_transform", TransformNormalAffine(m3, inNormal), wantWorldNormal, tol)

	// Singular and non-finite NormalMat3 must fail closed to zero Mat3.
	if got := NormalMat3(Mat3{}); got != (Mat3{}) {
		t.Fatalf("NormalMat3(zero) = %v, want zero", got)
	}
	if got := NormalMat3(Mat3{math.NaN(), 0, 0, 0, 1, 0, 0, 0, 1}); got != (Mat3{}) {
		t.Fatalf("NormalMat3(NaN) = %v, want zero", got)
	}
}

func TestAlgebraGoldenV1_ALG_INV_02_Euler6x2AndGimbalLock(t *testing.T) {
	g := loadAlgebraGoldenV1(t)
	tol := g.Tolerances.Float64

	if len(g.ALGInv02.Oblique6x2Cases) != 12 {
		t.Fatalf("expected 12 6x2 Euler cases, got %d", len(g.ALGInv02.Oblique6x2Cases))
	}

	for _, tc := range g.ALGInv02.Oblique6x2Cases {
		t.Run(tc.CaseID, func(t *testing.T) {
			order := parseEulerOrder(t, tc.Order)
			mode := parseEulerMode(t, tc.Mode)
			if order.String() != tc.Order || mode.String() != tc.Mode {
				t.Fatalf("String() mismatch: got (%q, %q), want (%q, %q)", order.String(), mode.String(), tc.Order, tc.Mode)
			}
			inAngles := vec3FromArr(tc.InputAnglesXYZRad)
			wantQ := quatFromArr(tc.ExpectedQuatXYZW)
			wantRT := vec3FromArr(tc.ExpectedRoundtripAngles)

			gotQ := EulerToQuat(inAngles, order, mode)
			assertQuatNear(t, "EulerToQuat", gotQ, wantQ, tol)
			if !almostEqualTol(quatNorm(gotQ), 1.0, tol) {
				t.Fatalf("EulerToQuat norm = %.17g, want 1", quatNorm(gotQ))
			}

			gotAngles := QuatToEuler(gotQ, order, mode)
			assertVec3Near(t, "QuatToEuler", gotAngles, wantRT, tol)

			// Verify named helpers agree bit-for-bit with generic EulerToQuat / QuatToEuler.
			switch {
			case order == EulerYXZ && mode == EulerIntrinsic:
				if hq := EulerYXZIntrinsicToQuat(inAngles); hq != gotQ {
					t.Fatalf("EulerYXZIntrinsicToQuat mismatch: %+v != %+v", hq, gotQ)
				}
				if ha := QuatToEulerYXZIntrinsic(gotQ); ha != gotAngles {
					t.Fatalf("QuatToEulerYXZIntrinsic mismatch: %+v != %+v", ha, gotAngles)
				}
			case order == EulerXYZ && mode == EulerExtrinsic:
				if hq := EulerXYZExtrinsicToQuat(inAngles); hq != gotQ {
					t.Fatalf("EulerXYZExtrinsicToQuat mismatch: %+v != %+v", hq, gotQ)
				}
				if ha := QuatToEulerXYZExtrinsic(gotQ); ha != gotAngles {
					t.Fatalf("QuatToEulerXYZExtrinsic mismatch: %+v != %+v", ha, gotAngles)
				}
			case order == EulerXYZ && mode == EulerIntrinsic:
				if hq := EulerXYZIntrinsicToQuat(inAngles); hq != gotQ {
					t.Fatalf("EulerXYZIntrinsicToQuat mismatch: %+v != %+v", hq, gotQ)
				}
				if ha := QuatToEulerXYZIntrinsic(gotQ); ha != gotAngles {
					t.Fatalf("QuatToEulerXYZIntrinsic mismatch: %+v != %+v", ha, gotAngles)
				}
			}
		})
	}

	for _, tc := range g.ALGInv02.GimbalLockCases {
		t.Run(tc.CaseID, func(t *testing.T) {
			order := parseEulerOrder(t, tc.Order)
			mode := parseEulerMode(t, tc.Mode)
			inAngles := vec3FromArr(tc.InputAnglesXYZRad)
			wantQ := quatFromArr(tc.ExpectedQuatXYZW)
			wantExtracted := vec3FromArr(tc.ExpectedExtractedAngles)

			gotQ := EulerToQuat(inAngles, order, mode)
			assertQuatNear(t, "gimbal_EulerToQuat", gotQ, wantQ, tol)

			extracted := QuatToEuler(gotQ, order, mode)
			assertVec3Near(t, "gimbal_QuatToEuler", extracted, wantExtracted, tol)

			// Verify rotation-matrix round-trip equivalence at gimbal lock.
			rtQ := EulerToQuat(extracted, order, mode)
			assertMat3Near(t, "gimbal_rot_mat_roundtrip", QuatToMat3(rtQ), QuatToMat3(gotQ), tol)
		})
	}

	// Exhaustive gimbal-lock matrix round-trip check across all 6 orders x 2 modes x +/-pi/2.
	allOrders := []EulerOrder{EulerXYZ, EulerXZY, EulerYXZ, EulerYZX, EulerZXY, EulerZYX}
	allModes := []EulerMode{EulerIntrinsic, EulerExtrinsic}
	for _, order := range allOrders {
		for _, mode := range allModes {
			for _, sign := range []float64{1.0, -1.0} {
				halfPi := sign * math.Pi * 0.5
				var locked Vec3
				switch order {
				case EulerXYZ, EulerZYX:
					locked = Vec3{X: 0.41, Y: halfPi, Z: -0.73}
				case EulerXZY, EulerYZX:
					locked = Vec3{X: 0.41, Y: -0.73, Z: halfPi}
				case EulerYXZ, EulerZXY:
					locked = Vec3{X: halfPi, Y: 0.41, Z: -0.73}
				}
				q := EulerToQuat(locked, order, mode)
				ext := QuatToEuler(q, order, mode)
				rtQ := EulerToQuat(ext, order, mode)
				assertMat3Near(t, order.String()+"_"+mode.String()+"_gimbal_rt", QuatToMat3(rtQ), QuatToMat3(q), tol)
			}
		}
	}

	// Non-finite Euler input fails closed to identity.
	if q := EulerToQuat(Vec3{X: math.NaN(), Y: 0.2, Z: 0.3}, EulerYXZ, EulerIntrinsic); q != (Quat{W: 1}) {
		t.Fatalf("EulerToQuat(NaN) = %+v, want identity", q)
	}
}

func TestAlgebraGoldenV1_ALG_INV_04_QuatFromVectors180AndZeroNormalize(t *testing.T) {
	g := loadAlgebraGoldenV1(t)
	tol := g.Tolerances.Float64

	for _, tc := range g.ALGInv04.AntiparallelCases {
		t.Run(tc.CaseID, func(t *testing.T) {
			from := vec3FromArr(tc.From)
			to := vec3FromArr(tc.To)
			q := QuatFromVectors(from, to)
			if !almostEqualTol(q.W, tc.ExpectedW, tol) {
				t.Fatalf("%s w = %.17g, want %.17g", tc.CaseID, q.W, tc.ExpectedW)
			}
			if !almostEqualTol(quatNorm(q), tc.ExpectedNorm, tol) {
				t.Fatalf("%s norm = %.17g, want %.17g", tc.CaseID, quatNorm(q), tc.ExpectedNorm)
			}
			rotated := QuatRotateVec(q, from)
			assertVec3Near(t, tc.CaseID+"_rotated", rotated, to, tol)
		})
	}

	obl := g.ALGInv04.GeneralObliqueCase
	t.Run(obl.CaseID, func(t *testing.T) {
		from := vec3FromArr(obl.From)
		to := vec3FromArr(obl.To)
		q := QuatFromVectors(from, to)
		assertQuatSameRotation(t, obl.CaseID, q, quatFromArr(obl.ExpectedQuatXYZW), tol)
		assertVec3Near(t, obl.CaseID+"_rotated", QuatRotateVec(q, from), to, tol)
	})

	zn := g.ALGInv04.ZeroNormalizeCase
	t.Run(zn.CaseID, func(t *testing.T) {
		got := Normalize(vec3FromArr(zn.InputVec3))
		want := vec3FromArr(zn.ExpectedVec3)
		if got != want {
			t.Fatalf("Normalize(%+v) = %+v, want %+v", zn.InputVec3, got, want)
		}
		if gotNaN := Normalize(Vec3{X: math.NaN(), Y: 1, Z: 0}); gotNaN != (Vec3{}) {
			t.Fatalf("Normalize(NaN) = %+v, want zero Vec3", gotNaN)
		}
		if gotInf := Normalize(Vec3{X: math.Inf(1), Y: 0, Z: 0}); gotInf != (Vec3{}) {
			t.Fatalf("Normalize(+Inf) = %+v, want zero Vec3", gotInf)
		}
	})
}

func TestAlgebraGoldenV1_ALG_INV_05_AcosClampAndSlerpPoisonGuard(t *testing.T) {
	g := loadAlgebraGoldenV1(t)
	tol := g.Tolerances.Float64

	for _, tc := range g.ALGInv05.AcosDriftCases {
		t.Run(tc.CaseID, func(t *testing.T) {
			got := SafeAcos(tc.InputDot)
			if math.IsNaN(got) || !almostEqualTol(got, tc.ExpectedRad, tol) {
				t.Fatalf("SafeAcos(%v) = %.17g, want %.17g", tc.InputDot, got, tc.ExpectedRad)
			}
		})
	}
	if got := SafeAcos(math.NaN()); got != 0 {
		t.Fatalf("SafeAcos(NaN) = %v, want 0", got)
	}

	sc := g.ALGInv05.SlerpShortestArcCase
	t.Run(sc.CaseID, func(t *testing.T) {
		got := QuatSlerp(quatFromArr(sc.Q0XYZW), quatFromArr(sc.Q1XYZW), sc.T)
		assertQuatNear(t, sc.CaseID, got, quatFromArr(sc.ExpectedQuatXYZW), tol)
		if !almostEqualTol(quatNorm(got), 1.0, tol) {
			t.Fatalf("%s norm = %.17g, want 1", sc.CaseID, quatNorm(got))
		}
	})

	validQ := quatFromArr(sc.Q0XYZW)
	for _, tc := range g.ALGInv05.SlerpPoisonCases {
		t.Run(tc.CaseID, func(t *testing.T) {
			want := quatFromArr(tc.ExpectedFallbackQuatXYZW)
			badVal := decodeHexF32(t, tc.HexF32BitPattern)
			poisonQ := Quat{X: badVal, Y: badVal, Z: badVal, W: badVal}
			if tc.FaultKind == "NaN" && !math.IsNaN(badVal) {
				t.Fatalf("expected decoded NaN for %s", tc.HexF32BitPattern)
			}
			if tc.FaultKind == "+Inf" && !math.IsInf(badVal, 1) {
				t.Fatalf("expected decoded +Inf for %s", tc.HexF32BitPattern)
			}

			for label, res := range map[string]Quat{
				"poison_q0":   QuatSlerp(poisonQ, validQ, 0.5),
				"poison_q1":   QuatSlerp(validQ, poisonQ, 0.5),
				"poison_both": QuatSlerp(poisonQ, poisonQ, 0.5),
			} {
				if res != want {
					t.Fatalf("%s/%s: got %+v, want %+v", tc.CaseID, label, res, want)
				}
			}
		})
	}
	// PLAN-0415 D1-06 / NEG-415-07: non-finite t returns QuatNormalize(q0) (matching aether/tecton).
	nonUnitQ0 := Quat{X: 2.0, Y: -4.0, Z: 2.0, W: 6.0}
	wantNormQ0 := QuatNormalize(nonUnitQ0)
	for _, badT := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		got := QuatSlerp(nonUnitQ0, validQ, badT)
		assertQuatNear(t, "NEG-415-07_non_finite_t", got, wantNormQ0, tolF64)
	}
	assertQuatNear(t, "QuatSlerp(t=NaN)", QuatSlerp(validQ, validQ, math.NaN()), QuatNormalize(validQ), tolF64)
	assertQuatNear(t, "QuatSlerp(t=+Inf)", QuatSlerp(validQ, validQ, math.Inf(1)), QuatNormalize(validQ), tolF64)
}

func TestAlgebraGoldenV1_ALG_INV_07_ExternalYawConversion(t *testing.T) {
	g := loadAlgebraGoldenV1(t)
	tol := g.Tolerances.Float64

	seenPresets := make(map[string]bool, 10)
	for _, tc := range g.ALGInv07.Cases {
		seenPresets[tc.Preset] = true
		t.Run(tc.CaseID, func(t *testing.T) {
			p, err := ParsePreset(tc.Preset)
			if err != nil {
				t.Fatalf("ParsePreset(%q): %v", tc.Preset, err)
			}
			conv, err := PresetConvention(p)
			if err != nil {
				t.Fatalf("PresetConvention(%q): %v", tc.Preset, err)
			}

			gotCanon := TransformYawToCanonical(tc.SrcYawRad, conv)
			if !almostEqualTol(gotCanon, tc.ExpectedCanonicalYawRad, tol) {
				t.Fatalf("TransformYawToCanonical(%v, %s) = %.17g, want %.17g",
					tc.SrcYawRad, tc.Preset, gotCanon, tc.ExpectedCanonicalYawRad)
			}

			gotSrc := TransformYawFromCanonical(gotCanon, conv)
			if !almostEqualTol(gotSrc, tc.ExpectedRoundtripSrcYawRad, tol) {
				t.Fatalf("TransformYawFromCanonical(%v, %s) = %.17g, want %.17g",
					gotCanon, tc.Preset, gotSrc, tc.ExpectedRoundtripSrcYawRad)
			}
		})
	}
	if len(seenPresets) != 10 {
		t.Fatalf("expected all 10 presets in ALG-INV-07, got %d", len(seenPresets))
	}

	// Non-finite yaw and invalid convention fail closed to 0.
	if got := TransformYawToCanonical(math.NaN(), Canonical()); got != 0 {
		t.Fatalf("TransformYawToCanonical(NaN) = %v, want 0", got)
	}
	if got := TransformYawFromCanonical(math.Inf(-1), Canonical()); got != 0 {
		t.Fatalf("TransformYawFromCanonical(-Inf) = %v, want 0", got)
	}
	if got := TransformYawToCanonical(0.5, Convention{Handedness: "Bad"}); got != 0 {
		t.Fatalf("TransformYawToCanonical(invalid conv) = %v, want 0", got)
	}
	if got := TransformYawFromCanonical(0.5, Convention{Handedness: "Bad"}); got != 0 {
		t.Fatalf("TransformYawFromCanonical(invalid conv) = %v, want 0", got)
	}
}

func TestLookAtQuatXYZW_CanonicalAndDegenerate(t *testing.T) {
	// Verify DegToRad / RadToDeg exactness.
	if !almostEqualTol(DegToRad(180.0), math.Pi, tolF64) ||
		!almostEqualTol(DegToRad(-90.0), -math.Pi*0.5, tolF64) ||
		!almostEqualTol(RadToDeg(math.Pi*0.25), 45.0, tolF64) {
		t.Fatalf("DegToRad / RadToDeg mismatch")
	}

	// Verify parity with all LookAtRH golden v2 cases + G5 rolled/pitched camera.
	g2 := loadGoldenV2(t)
	checkLookAt := func(t *testing.T, name string, eye, target, up Vec3) {
		t.Helper()
		_, wantRight, wantUp, wantFwd := LookAtRH(eye, target, up)
		q := LookAtQuatXYZW(eye, target, up)
		if !almostEqualTol(quatNorm(q), 1.0, tolF64) {
			t.Fatalf("%s: non-unit quaternion norm %.17g", name, quatNorm(q))
		}
		assertVec3Near(t, name+"_forward", QuatRotateVec(q, Vec3{Z: -1}), wantFwd, tolF64)
		assertVec3Near(t, name+"_right", QuatRotateVec(q, Vec3{X: 1}), wantRight, tolF64)
		assertVec3Near(t, name+"_up", QuatRotateVec(q, Vec3{Y: 1}), wantUp, tolF64)
	}

	for _, tc := range g2.LookAtRHCases {
		t.Run("v2/"+tc.Name, func(t *testing.T) {
			checkLookAt(t, tc.Name, vec3FromArr(tc.Eye), vec3FromArr(tc.Target), vec3FromArr(tc.Up))
		})
	}
	g5 := g2.G5RolledPitchedCamera
	t.Run("v2/G5_rolled_pitched", func(t *testing.T) {
		checkLookAt(t, g5.Name, vec3FromArr(g5.Eye), vec3FromArr(g5.Target), vec3FromArr(g5.Up))
	})

	// Explicit oblique & degenerate cases: eye == target, forward || up, zero up, NaN/Inf.
	degenCases := []struct {
		name        string
		eye         Vec3
		target      Vec3
		up          Vec3
		expectIdent bool
		wantFwd     Vec3
	}{
		{
			name:        "eye_equals_target",
			eye:         Vec3{X: 3, Y: 4, Z: 5},
			target:      Vec3{X: 3, Y: 4, Z: 5},
			up:          Vec3{Y: 1},
			expectIdent: true,
		},
		{
			name:        "eye_nan",
			eye:         Vec3{X: math.NaN(), Y: 0, Z: 0},
			target:      Vec3{Z: -1},
			up:          Vec3{Y: 1},
			expectIdent: true,
		},
		{
			name:        "target_inf",
			eye:         Vec3{},
			target:      Vec3{Z: math.Inf(-1)},
			up:          Vec3{Y: 1},
			expectIdent: true,
		},
		{
			name:    "look_straight_up_collinear",
			eye:     Vec3{},
			target:  Vec3{Y: 5},
			up:      Vec3{Y: 1},
			wantFwd: Vec3{Y: 1},
		},
		{
			name:    "look_straight_down_collinear",
			eye:     Vec3{Y: 5},
			target:  Vec3{},
			up:      Vec3{Y: 1},
			wantFwd: Vec3{Y: -1},
		},
		{
			name:    "zero_up_canonical_look",
			eye:     Vec3{Z: 5},
			target:  Vec3{},
			up:      Vec3{},
			wantFwd: Vec3{Z: -1},
		},
		{
			name:    "nan_up_fallback",
			eye:     Vec3{X: 2, Y: 1, Z: 4},
			target:  Vec3{X: -1, Y: 0, Z: -2},
			up:      Vec3{X: math.NaN(), Y: 1, Z: 0},
			wantFwd: Normalize(Vec3{X: -3, Y: -1, Z: -6}),
		},
	}

	for _, tc := range degenCases {
		t.Run("degenerate/"+tc.name, func(t *testing.T) {
			q := LookAtQuatXYZW(tc.eye, tc.target, tc.up)
			if !isFiniteQuat(q) {
				t.Fatalf("%s: non-finite quaternion %+v", tc.name, q)
			}
			if !almostEqualTol(quatNorm(q), 1.0, tolF64) {
				t.Fatalf("%s: non-unit norm %.17g", tc.name, quatNorm(q))
			}
			if tc.expectIdent {
				if q != (Quat{W: 1}) {
					t.Fatalf("%s: got %+v, want identity", tc.name, q)
				}
				return
			}
			assertVec3Near(t, tc.name+"_forward", QuatRotateVec(q, Vec3{Z: -1}), tc.wantFwd, tolF64)
			r := QuatRotateVec(q, Vec3{X: 1})
			u := QuatRotateVec(q, Vec3{Y: 1})
			b := QuatRotateVec(q, Vec3{Z: 1})
			if det := Det3(r, u, b); !almostEqualTol(det, 1.0, tolF64) {
				t.Fatalf("%s: expected RH orthonormal Det3=+1, got %.17g", tc.name, det)
			}
		})
	}
}

func TestNegativeMutations_NEG405_03(t *testing.T) {
	g := loadAlgebraGoldenV1(t)

	// 1. Oblique 3-axis angles (-0.5676, 1.2870, 0.7194) MUST diverge sharply between
	// EulerIntrinsic and EulerExtrinsic (anti-fake-green proof against symmetric angle tests).
	oblique := Vec3{X: -0.5676, Y: 1.2870, Z: 0.7194}
	qInt := EulerXYZIntrinsicToQuat(oblique)
	qExt := EulerXYZExtrinsicToQuat(oblique)
	diff := math.Abs(qInt.X-qExt.X) + math.Abs(qInt.Y-qExt.Y) + math.Abs(qInt.Z-qExt.Z) + math.Abs(qInt.W-qExt.W)
	if diff < 0.5 {
		t.Fatalf("NEG-405-03: Intrinsic vs Extrinsic XYZ must diverge sharply on oblique angles, got diff=%v", diff)
	}

	// 2. Omitting sign(det3) on ALG-INV-01 det=-3 reflection must invert the world normal.
	m4 := Mat4FromTRS(vec3FromArr(g.ALGInv01.Translation), quatFromArr(g.ALGInv01.RotationXYZW), vec3FromArr(g.ALGInv01.Scale))
	m3 := m4.UpperMat3()
	wrongNormal := Normalize(m3.Cofactor().MulVec3(vec3FromArr(g.ALGInv01.InputNormal)))
	wantNormal := vec3FromArr(g.ALGInv01.ExpectedWorldNormal)
	if Dot(wrongNormal, wantNormal) > -0.999999 {
		t.Fatalf("NEG-405-03: omitting sign(det3) on ALG-INV-01 must invert normal, got dot=%v", Dot(wrongNormal, wantNormal))
	}
}

func TestZeroAllocations_AlgebraHotPaths(t *testing.T) {
	eye := Vec3{X: 10.0, Y: 5.0, Z: 18.0}
	target := Vec3{X: -2.0, Y: 1.5, Z: -4.0}
	up := Vec3{X: 0.0, Y: 1.0, Z: 0.0}
	angles := Vec3{X: -0.5676, Y: 1.2870, Z: 0.7194}
	q0 := Quat{X: 0.08, Y: -0.2, Z: 0.56, W: 0.8}
	q1 := Quat{X: -0.36, Y: 0.48, Z: -0.64, W: -0.48}
	ueConv, err := PresetConvention(PresetUnrealLHZUpCm)
	if err != nil {
		t.Fatal(err)
	}
	m3 := Mat4FromTRS(Vec3{X: 1.25, Y: -2.5, Z: 3.75}, q0, Vec3{X: -2.0, Y: 0.5, Z: 3.0}).UpperMat3()

	var sink float64
	checkZeroAlloc := func(name string, fn func()) {
		t.Helper()
		allocs := testing.AllocsPerRun(100, fn)
		if allocs != 0 {
			t.Fatalf("%s allocated %.2f times/op, want 0 allocs/op", name, allocs)
		}
	}

	checkZeroAlloc("LookAtQuatXYZW", func() {
		q := LookAtQuatXYZW(eye, target, up)
		sink += q.X + q.Y + q.Z + q.W
	})
	checkZeroAlloc("EulerToQuat", func() {
		q := EulerToQuat(angles, EulerYXZ, EulerIntrinsic)
		sink += q.W
	})
	checkZeroAlloc("QuatToEuler", func() {
		e := QuatToEuler(q0, EulerYXZ, EulerIntrinsic)
		sink += e.X + e.Y + e.Z
	})
	checkZeroAlloc("QuatSlerp", func() {
		q := QuatSlerp(q0, q1, 0.375)
		sink += q.W
	})
	checkZeroAlloc("QuatFromVectors", func() {
		q := QuatFromVectors(Vec3{X: 0.36, Y: 0.48, Z: 0.8}, Vec3{X: -0.48, Y: 0.8, Z: 0.36})
		sink += q.W
	})
	checkZeroAlloc("TransformYawToCanonical", func() {
		sink += TransformYawToCanonical(0.6435011087932844, ueConv)
	})
	checkZeroAlloc("TransformYawFromCanonical", func() {
		sink += TransformYawFromCanonical(-0.6435011087932844, ueConv)
	})
	checkZeroAlloc("NormalMat3", func() {
		nm := NormalMat3(m3)
		sink += nm[0]
	})
	if math.IsNaN(sink) {
		t.Fatal("unexpected NaN sink")
	}
}

func BenchmarkLookAtQuatXYZW(b *testing.B) {
	eye := Vec3{X: 10.0, Y: 5.0, Z: 18.0}
	target := Vec3{X: -2.0, Y: 1.5, Z: -4.0}
	up := Vec3{X: 0.0, Y: 1.0, Z: 0.0}

	b.ReportAllocs()
	b.ResetTimer()
	var sink float64
	for range b.N {
		q := LookAtQuatXYZW(eye, target, up)
		sink += q.X + q.Y + q.Z + q.W
	}
	if sink == 0 {
		b.Fatal("unexpected zero sink")
	}
}
