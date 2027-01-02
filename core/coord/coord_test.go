package coord

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
)

const tolF64 = 1e-12

type goldenV2 struct {
	SchemaVersion          string                      `json:"schema_version"`
	ContractID             string                      `json:"contract_id"`
	Tolerances             goldenTolerances            `json:"tolerances"`
	LookAtRHCases          []goldenLookAtCase          `json:"look_at_rh_cases"`
	PerspectiveRHZOCases   []goldenPerspCase           `json:"perspective_rh_zo_cases"`
	PerspectiveRHRevZCases []goldenPerspCase           `json:"perspective_rh_revz_cases"`
	OrthoRHZOCases         []goldenOrthoCase           `json:"ortho_rh_zo_cases"`
	LookAtYawNegZCases     []goldenYawCase             `json:"look_at_yaw_neg_z_cases"`
	EulerCases             []goldenEulerCase           `json:"euler_cases"`
	CanonicalPrimitives    goldenCanonicalPrimitives   `json:"canonical_primitives"`
	Presets10Cases         map[string]goldenPresetCase `json:"presets_10_cases"`
	G3NonUniformMirrored   goldenG3AffineCase          `json:"G3_nonuniform_mirrored_transform"`
	G4TopLeftNormalMap     goldenG4NormalMapCase       `json:"G4_top_left_normal_map_cases"`
	G5RolledPitchedCamera  goldenG5CameraCase          `json:"G5_rolled_pitched_camera_case"`
	G6Fixed64Cases         []goldenFixed64Case         `json:"G6_fixed64_q32_32_cases"`
	G6LWCRebasing          goldenLWCRebasingCase       `json:"G6_lwc_rebasing_case"`
	ExtendedSpatialInvar   goldenExtendedInvariants    `json:"extended_spatial_invariants"`
}

type goldenTolerances struct {
	Float64 float64 `json:"float64"`
	Float32 float64 `json:"float32"`
}

type goldenLookAtCase struct {
	Name                 string         `json:"name"`
	Eye                  [3]float64     `json:"eye"`
	Target               [3]float64     `json:"target"`
	Up                   [3]float64     `json:"up"`
	ExpectedViewColMajor [16]float64    `json:"expected_view_col_major"`
	ExpectedCamBasis     goldenCamBasis `json:"expected_cam_basis"`
}

type goldenCamBasis struct {
	Right   [3]float64 `json:"right"`
	Up      [3]float64 `json:"up"`
	Forward [3]float64 `json:"forward"`
}

type goldenPerspCase struct {
	Name                 string      `json:"name"`
	FovYRad              float64     `json:"fov_y_rad"`
	Aspect               float64     `json:"aspect"`
	ZNear                float64     `json:"z_near"`
	ZFar                 float64     `json:"z_far"`
	ExpectedProjColMajor [16]float64 `json:"expected_proj_col_major"`
	NDCZAtNear           float64     `json:"ndc_z_at_near"`
	NDCZAtFar            float64     `json:"ndc_z_at_far"`
}

type goldenOrthoCase struct {
	Name                 string      `json:"name"`
	Left                 float64     `json:"left"`
	Right                float64     `json:"right"`
	Bottom               float64     `json:"bottom"`
	Top                  float64     `json:"top"`
	ZNear                float64     `json:"z_near"`
	ZFar                 float64     `json:"z_far"`
	ExpectedProjColMajor [16]float64 `json:"expected_proj_col_major"`
	NDCZAtNear           float64     `json:"ndc_z_at_near"`
	NDCZAtFar            float64     `json:"ndc_z_at_far"`
}

type goldenYawCase struct {
	Name                   string     `json:"name"`
	DX                     float64    `json:"dx"`
	DZ                     float64    `json:"dz"`
	ExpectedYawRad         float64    `json:"expected_yaw_rad"`
	ExpectedRotatedForward [3]float64 `json:"expected_rotated_forward"`
}

type goldenEulerCase struct {
	Name             string     `json:"name"`
	Order            string     `json:"order"`
	EulerRad         [3]float64 `json:"euler_rad"`
	ExpectedQuatXYZW [4]float64 `json:"expected_quat_xyzw"`
}

type goldenCanonicalPrimitives struct {
	G1Point                 [3]float64   `json:"G1_point"`
	G1Direction             [3]float64   `json:"G1_direction"`
	G1VecA                  [3]float64   `json:"G1_vec_a"`
	G1VecB                  [3]float64   `json:"G1_vec_b"`
	G1CrossAB               [3]float64   `json:"G1_cross_a_b"`
	G2QuatNegHemisphereXYZW [4]float64   `json:"G2_quat_neg_hemisphere_xyzw"`
	G2CubicSplineDQDTXYZW   [4]float64   `json:"G2_cubicspline_dq_dt_xyzw"`
	G3Normal                [3]float64   `json:"G3_normal"`
	G3TangentXYZW           [4]float64   `json:"G3_tangent_xyzw"`
	G4TetrahedronVertices   [][3]float64 `json:"G4_tetrahedron_vertices"`
	G4TetrahedronIndices    [][3]uint32  `json:"G4_tetrahedron_indices"`
	G4TetrahedronSignedVol  float64      `json:"G4_tetrahedron_signed_volume"`
}

type goldenPresetCase struct {
	MetersPerUnit               float64       `json:"meters_per_unit"`
	ToCanonicalBasis            [3][3]float64 `json:"to_canonical_basis"`
	Det                         float64       `json:"det"`
	FlipsWinding                bool          `json:"flips_winding"`
	FlipsUvV                    bool          `json:"flips_uv_v"`
	FlipsTangentW               bool          `json:"flips_tangent_w"`
	FlipsNormalG                bool          `json:"flips_normal_g"`
	PointInPreset               [3]float64    `json:"point_in_preset"`
	DirectionInPreset           [3]float64    `json:"direction_in_preset"`
	QuatNegHemisphereInPreset   [4]float64    `json:"quat_neg_hemisphere_xyzw_in_preset"`
	CubicSplineDQDTInPreset     [4]float64    `json:"cubicspline_dq_dt_xyzw_in_preset"`
	NormalInPreset              [3]float64    `json:"normal_in_preset"`
	TangentInPreset             [4]float64    `json:"tangent_xyzw_in_preset"`
	TetrahedronVerticesInPreset [][3]float64  `json:"tetrahedron_vertices_in_preset"`
	TetrahedronIndicesInPreset  [][3]uint32   `json:"tetrahedron_indices_in_preset"`
}

type goldenG3AffineCase struct {
	MatrixRowMajor3x3   [3][3]float64 `json:"matrix_row_major_3x3"`
	Det                 float64       `json:"det"`
	InputNormal         [3]float64    `json:"input_normal"`
	InputTangentXYZW    [4]float64    `json:"input_tangent_xyzw"`
	ExpectedNormal      [3]float64    `json:"expected_normal"`
	ExpectedTangentXYZW [4]float64    `json:"expected_tangent_xyzw"`
}

type goldenG4NormalMapCase struct {
	QuadNormal                  [3]float64 `json:"quad_normal"`
	QuadTangentUnmirroredXYZW   [4]float64 `json:"quad_tangent_unmirrored_xyzw"`
	QuadTangentMirroredXYZW     [4]float64 `json:"quad_tangent_mirrored_xyzw"`
	SampleTangentSpaceNormal    [3]float64 `json:"sample_tangent_space_normal"`
	ExpectedWorldNormalUnmirror [3]float64 `json:"expected_world_normal_unmirrored"`
	ExpectedWorldNormalMirror   [3]float64 `json:"expected_world_normal_mirrored"`
}

type goldenG5CameraCase struct {
	Name                   string         `json:"name"`
	Eye                    [3]float64     `json:"eye"`
	Target                 [3]float64     `json:"target"`
	Up                     [3]float64     `json:"up"`
	ExpectedViewColMajor   [16]float64    `json:"expected_view_col_major"`
	ExpectedCamBasis       goldenCamBasis `json:"expected_cam_basis"`
	ExpectedProjStdZColMaj [16]float64    `json:"expected_proj_stdz_col_major"`
	ExpectedProjRevZColMaj [16]float64    `json:"expected_proj_revz_col_major"`
	ExpectedOpenCVRRowMaj  [3][3]float64  `json:"expected_opencv_R_row_major"`
	ExpectedOpenCVT        [3]float64     `json:"expected_opencv_t"`
}

type goldenFixed64Case struct {
	Name          string `json:"name"`
	RawI64        int64  `json:"raw_i64"`
	ExpectedToInt int32  `json:"expected_to_int"`
}

type goldenLWCRebasingCase struct {
	WorldOriginM     [3]float64 `json:"world_origin_m"`
	EntityWorldM     [3]float64 `json:"entity_world_m"`
	ExpectedLocalF32 [3]float32 `json:"expected_local_f32"`
}

type goldenExtendedInvariants struct {
	INV06EnvMapCases []struct {
		Name      string     `json:"name"`
		Dir       [3]float64 `json:"dir"`
		ExpectedU float64    `json:"expected_u"`
		ExpectedV float64    `json:"expected_v"`
	} `json:"INV_06_envmap_longitude_cases"`
	INV07LightCases []struct {
		Name              string     `json:"name"`
		LightTravelDir    [3]float64 `json:"light_travel_dir"`
		ToLightDir        [3]float64 `json:"to_light_dir"`
		ExpectedDot       float64    `json:"expected_dot"`
		LocalEmissionAxis [3]float64 `json:"local_emission_axis"`
	} `json:"INV_07_light_direction_cases"`
	INV08PixelCases []struct {
		Width          int        `json:"width"`
		Height         int        `json:"height"`
		PX             int        `json:"px"`
		PY             int        `json:"py"`
		ExpectedUV     [2]float64 `json:"expected_uv"`
		ExpectedNDCYUp [2]float64 `json:"expected_ndc_y_up"`
	} `json:"INV_08_pixel_center_roundtrip_cases"`
}

func loadGoldenV2(t *testing.T) goldenV2 {
	t.Helper()
	testdataPath := filepath.Join("testdata", "coordinate_parity_vectors.v2.json")
	raw, err := os.ReadFile(testdataPath)
	if err != nil {
		t.Fatalf("read golden v2 fixture %s: %v", testdataPath, err)
	}
	// If sibling all-overview exists in local monorepo workspace, verify testdata stays locked in sync.
	siblingPath := filepath.Join("..", "..", "..", "all-overview", "schemas", "golden", "coordinate_parity_vectors.v2.json")
	if siblingRaw, sErr := os.ReadFile(siblingPath); sErr == nil {
		if !bytes.Equal(raw, siblingRaw) {
			t.Fatalf("testdata golden fixture diverged from %s", siblingPath)
		}
	}
	var g goldenV2
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("unmarshal golden v2: %v", err)
	}
	if g.ContractID != "DERVGEN-COORD-PARITY-V2" {
		t.Fatalf("unexpected contract_id %q", g.ContractID)
	}
	return g
}

func almostEqualTol(a, b, tol float64) bool {
	return math.Abs(a-b) <= tol
}

func assertVec3Near(t *testing.T, label string, got, want Vec3, tol float64) {
	t.Helper()
	if !almostEqualTol(got.X, want.X, tol) ||
		!almostEqualTol(got.Y, want.Y, tol) ||
		!almostEqualTol(got.Z, want.Z, tol) {
		t.Fatalf("%s: got %+v, want %+v (tol=%g)", label, got, want, tol)
	}
}

func assertVec4Near(t *testing.T, label string, got, want Vec4, tol float64) {
	t.Helper()
	if !almostEqualTol(got.X, want.X, tol) ||
		!almostEqualTol(got.Y, want.Y, tol) ||
		!almostEqualTol(got.Z, want.Z, tol) ||
		!almostEqualTol(got.W, want.W, tol) {
		t.Fatalf("%s: got %+v, want %+v (tol=%g)", label, got, want, tol)
	}
}

func assertQuatNear(t *testing.T, label string, got, want Quat, tol float64) {
	t.Helper()
	if !almostEqualTol(got.X, want.X, tol) ||
		!almostEqualTol(got.Y, want.Y, tol) ||
		!almostEqualTol(got.Z, want.Z, tol) ||
		!almostEqualTol(got.W, want.W, tol) {
		t.Fatalf("%s: got %+v, want %+v (tol=%g)", label, got, want, tol)
	}
}

func assertMat4Near(t *testing.T, label string, got Mat4, want [16]float64) {
	t.Helper()
	for i := range 16 {
		if !almostEqualTol(got[i], want[i], tolF64) {
			t.Fatalf("%s[%d]: got %.17g, want %.17g (tol=%g)", label, i, got[i], want[i], tolF64)
		}
	}
}

func vec3FromArr(a [3]float64) Vec3 {
	return Vec3{X: a[0], Y: a[1], Z: a[2]}
}

func vec4FromArr(a [4]float64) Vec4 {
	return Vec4{X: a[0], Y: a[1], Z: a[2], W: a[3]}
}

func quatFromArr(a [4]float64) Quat {
	return Quat{X: a[0], Y: a[1], Z: a[2], W: a[3]}
}

func mat3FromRows(rows [3][3]float64) Mat3 {
	return Mat3{
		rows[0][0], rows[0][1], rows[0][2],
		rows[1][0], rows[1][1], rows[1][2],
		rows[2][0], rows[2][1], rows[2][2],
	}
}

func flattenIndices(tris [][3]uint32) []uint32 {
	out := make([]uint32, 0, len(tris)*3)
	for _, tri := range tris {
		out = append(out, tri[0], tri[1], tri[2])
	}
	return out
}

func projectClipZ(proj Mat4, viewZ float64) float64 {
	// Multiply column-major proj by (0, 0, viewZ, 1): row 2 is [2,6,10,14], row 3 is [3,7,11,15].
	clipZ := proj[10]*viewZ + proj[14]
	clipW := proj[11]*viewZ + proj[15]
	return clipZ / clipW
}

func TestCanonicalConventionAndPresets(t *testing.T) {
	c := Canonical()
	if !c.IsCanonical() {
		t.Fatalf("Canonical() must satisfy IsCanonical()")
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Canonical().Validate() failed: %v", err)
	}
	if CanonicalWinding != "CCW" || CanonicalDepthRange != "ZeroToOne" || DepthRangeNegOneToOne != "NegOneToOne" || CanonicalUvOrigin != "TopLeft" || CanonicalNormalMapY != "OpenGLPlusY" {
		t.Fatalf("unexpected canonical constants")
	}

	presets := AllPresets()
	if len(presets) != 10 {
		t.Fatalf("expected 10 presets, got %d", len(presets))
	}
	for _, p := range presets {
		parsed, err := ParsePreset(string(p))
		if err != nil || parsed != p {
			t.Fatalf("ParsePreset(%q) = (%q, %v)", p, parsed, err)
		}
		conv, err := PresetConvention(p)
		if err != nil {
			t.Fatalf("PresetConvention(%q) failed: %v", p, err)
		}
		if err := conv.Validate(); err != nil {
			t.Fatalf("PresetConvention(%q).Validate() failed: %v", p, err)
		}
	}
	if _, err := ParsePreset("UnknownEngine"); !errors.Is(err, ErrUnknownPreset) {
		t.Fatalf("expected ErrUnknownPreset, got %v", err)
	}
	// VulkanNDC has ClipY=Down, so it is NOT Canonical.
	vkConv, _ := PresetConvention(PresetVulkanNDC)
	if vkConv.IsCanonical() {
		t.Fatalf("VulkanNDC must not report IsCanonical() because clip_y=Down")
	}
	// IsCanonical must reject StandardZ DepthDir, NegOneToOne DepthRange, and non-unit/zero/non-finite MetersPerUnit.
	stdZ := Canonical()
	stdZ.DepthDir = DepthDirStandardZ
	if stdZ.IsCanonical() {
		t.Fatalf("DepthDir=StandardZ must not report IsCanonical()")
	}
	negDepth := Canonical()
	negDepth.DepthRange = DepthRangeNegOneToOne
	if negDepth.IsCanonical() {
		t.Fatalf("DepthRange=NegOneToOne must not report IsCanonical()")
	}
	for _, badMPU := range []float64{0, -1.0, 0.01, 1.0 + 1e-9, math.NaN(), math.Inf(1)} {
		bad := Canonical()
		bad.MetersPerUnit = badMPU
		if bad.IsCanonical() {
			t.Fatalf("MetersPerUnit=%v must not report IsCanonical()", badMPU)
		}
	}
	nearUnit := Canonical()
	nearUnit.MetersPerUnit = 1.0 + 1e-13
	if !nearUnit.IsCanonical() {
		t.Fatalf("MetersPerUnit within 1e-12 of 1.0 should satisfy IsCanonical()")
	}
	// OpenCV uses -Y Up.
	cvConv, _ := PresetConvention(PresetOpenCV)
	if cvConv.Up != AxisNegY || cvConv.Forward != AxisPosZ {
		t.Fatalf("OpenCV must use -Y up and +Z forward, got up=%s fwd=%s", cvConv.Up, cvConv.Forward)
	}
}

func TestParseConventionJSON_FailClosed(t *testing.T) {
	// Valid v1 canonical wire JSON
	c, err := ParseConventionJSON([]byte(`{"handedness":"RightHanded","up":"+Y","forward":"-Z","unit":"meter"}`))
	if err != nil || !c.IsCanonical() {
		t.Fatalf("expected valid canonical convention, got %+v err=%v", c, err)
	}

	// Valid v2 full wire JSON (OpenCV -Y Up)
	c, err = ParseConventionJSON([]byte(`{"handedness":"RightHanded","up":"-Y","forward":"+Z","meters_per_unit":1.0,"front_face":"CCW","uv_origin":"TopLeft","normal_map_y":"OpenGLPlusY","asset_front":"+Z","wire_quat_order":"xyzw"}`))
	if err != nil || c.Up != AxisNegY || c.Forward != AxisPosZ {
		t.Fatalf("expected valid OpenCV v2 convention, got %+v err=%v", c, err)
	}

	// Valid v2 cm scale without unit="meter"
	c, err = ParseConventionJSON([]byte(`{"handedness":"LeftHanded","up":"+Z","forward":"+X","meters_per_unit":0.01,"front_face":"CW","uv_origin":"TopLeft","normal_map_y":"DirectXMinusY"}`))
	if err != nil || c.MetersPerUnit != 0.01 || c.Unit != "" {
		t.Fatalf("expected valid UE cm convention, got %+v err=%v", c, err)
	}

	// Valid cross-language depth_range="NegOneToOne" (parity with aether coord_frame.h & tecton coord-wire.ts)
	c, err = ParseConventionJSON([]byte(`{"handedness":"RightHanded","up":"+Y","forward":"-Z","depth_range":"NegOneToOne","depth_dir":"StandardZ","clip_y":"Up"}`))
	if err != nil || c.DepthRange != DepthRangeNegOneToOne || c.DepthDir != DepthDirStandardZ || c.IsCanonical() {
		t.Fatalf("expected valid NegOneToOne non-canonical convention, got %+v err=%v", c, err)
	}

	// Round-trip JSON marshal -> ParseConventionJSON parity for all 10 built-in presets
	// (including non-meter UnrealLHZUpCm, WoW, and OpenUSDDefaultCm without "unit":"meter").
	for _, p := range AllPresets() {
		want, pErr := PresetConvention(p)
		if pErr != nil {
			t.Fatalf("PresetConvention(%q): %v", p, pErr)
		}
		encoded, mErr := json.Marshal(want)
		if mErr != nil {
			t.Fatalf("json.Marshal(%q): %v", p, mErr)
		}
		got, parseErr := ParseConventionJSON(encoded)
		if parseErr != nil {
			t.Fatalf("ParseConventionJSON(preset %q) failed: %v (json=%s)", p, parseErr, string(encoded))
		}
		if got != want {
			t.Fatalf("preset %q JSON round-trip mismatch: got %+v, want %+v", p, got, want)
		}
	}

	// Reject legacy/unregistered wire keys (upAxis, forwardAxis, upVector, forwardVector, winding, wrong-case keys)
	legacyPayloads := []string{
		`{"handedness":"RightHanded","upAxis":"Z","forwardAxis":"PositiveY"}`,
		`{"handedness":"RightHanded","upVector":[0,1,0],"forwardVector":[0,0,-1]}`,
		`{"handedness":"RightHanded","up_axis":"+Y","forward_axis":"-Z"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","winding":"CCW"}`,
		`{"HANDEDNESS":"RightHanded","UP":"+Y","FORWARD":"-Z"}`,
	}
	for _, payload := range legacyPayloads {
		if _, err := ParseConventionJSON([]byte(payload)); !errors.Is(err, ErrUnknownField) || errors.Is(err, ErrInvalidConvention) {
			t.Fatalf("payload %s: expected ErrUnknownField (only), got %v", payload, err)
		}
	}

	// Reject collinear axes (including -Y/+Y)
	for _, payload := range []string{
		`{"handedness":"RightHanded","up":"+Y","forward":"+Y"}`,
		`{"handedness":"RightHanded","up":"-Y","forward":"+Y"}`,
		`{"handedness":"RightHanded","up":"+Z","forward":"-Z"}`,
	} {
		if _, err := ParseConventionJSON([]byte(payload)); !errors.Is(err, ErrDegenerateAxes) {
			t.Fatalf("payload %s: expected ErrDegenerateAxes, got %v", payload, err)
		}
	}

	// Reject empty/non-object JSON, "null", "{}", missing required keys, explicit null on ANY field,
	// empty string fields, wrong types, duplicate keys, legacy NegativeOneToOne, non-positive meters_per_unit,
	// forbidden unit aliases, wxyz wire order, and trailing garbage (all must wrap ErrInvalidConvention, NOT ErrUnknownField).
	invalidPayloads := []string{
		``,
		`   `,
		`null`,
		`{}`,
		`[]`,
		`123`,
		`"RightHanded"`,
		`true`,
		`{`,
		`{"handedness":"RightHanded"`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z",}`,
		// Missing required keys (must never backfill defaults)
		`{"up":"+Y","forward":"-Z"}`,
		`{"handedness":"RightHanded","forward":"-Z"}`,
		`{"handedness":"RightHanded","up":"+Y"}`,
		// Explicit null on EVERY supported wire field
		`{"handedness":null,"up":"+Y","forward":"-Z"}`,
		`{"handedness":"RightHanded","up":null,"forward":"-Z"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","asset_front":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","unit":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","front_face":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","uv_origin":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","normal_map_y":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","depth_range":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","depth_dir":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","clip_y":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","wire_quat_order":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","extrinsics_kind":null}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","meters_per_unit":null}`,
		// Explicit empty strings
		`{"handedness":"","up":"+Y","forward":"-Z"}`,
		`{"handedness":"RightHanded","up":"","forward":"-Z"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":""}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","unit":""}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","wire_quat_order":""}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","extrinsics_kind":""}`,
		// Wrong field types
		`{"handedness":123,"up":"+Y","forward":"-Z"}`,
		`{"handedness":"RightHanded","up":["+Y"],"forward":"-Z"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":true}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","meters_per_unit":"1.0"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","meters_per_unit":true}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","front_face":{}}`,
		// Duplicate keys
		`{"handedness":"RightHanded","handedness":"RightHanded","up":"+Y","forward":"-Z"}`,
		// Invalid enum / scale / unit / trailing garbage
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","depth_range":"NegativeOneToOne"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","depth_dir":"InvalidZ"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","clip_y":"Sideways"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","meters_per_unit":0}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","meters_per_unit":-0.01}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","unit":"metric"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","unit":"METER"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","unit":"meter","meters_per_unit":0.01}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","wire_quat_order":"wxyz"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","extrinsics_kind":"InvalidKind"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","front_face":"Invalid"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","uv_origin":"Center"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z","normal_map_y":"Vulkan"}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z"} {"extra":1}`,
		`{"handedness":"RightHanded","up":"+Y","forward":"-Z"} trailing`,
	}
	for _, payload := range invalidPayloads {
		if _, err := ParseConventionJSON([]byte(payload)); !errors.Is(err, ErrInvalidConvention) || errors.Is(err, ErrUnknownField) {
			t.Fatalf("payload %q: expected ErrInvalidConvention (not ErrUnknownField), got %v", payload, err)
		}
	}
}

func TestRightHandedDet3(t *testing.T) {
	if d := Det3(Vec3{1, 0, 0}, Vec3{0, 1, 0}, Vec3{0, 0, 1}); !almostEqualTol(d, 1.0, tolF64) {
		t.Fatalf("expected det=+1 for RH basis, got %v", d)
	}
	if d := Det3(Vec3{1, 0, 0}, Vec3{0, 1, 0}, Vec3{0, 0, -1}); !almostEqualTol(d, -1.0, tolF64) {
		t.Fatalf("expected det=-1 for LH basis, got %v", d)
	}
}

func TestGoldenV2_All10Presets_And_RoundTrip_INV04(t *testing.T) {
	g := loadGoldenV2(t)
	tol := g.Tolerances.Float64
	if tol <= 0 {
		tol = tolF64
	}

	prim := g.CanonicalPrimitives
	// Verify G1 cross product & G4 canonical signed volume
	assertVec3Near(t, "G1_cross_a_b", Cross(vec3FromArr(prim.G1VecA), vec3FromArr(prim.G1VecB)), vec3FromArr(prim.G1CrossAB), tol)

	canTetVerts := make([]Vec3, len(prim.G4TetrahedronVertices))
	for i, v := range prim.G4TetrahedronVertices {
		canTetVerts[i] = vec3FromArr(v)
	}
	canTetIndices := flattenIndices(prim.G4TetrahedronIndices)
	canVol := SignedVolume(canTetVerts, canTetIndices)
	if !almostEqualTol(canVol, prim.G4TetrahedronSignedVol, tol) || canVol <= 0 {
		t.Fatalf("canonical tetrahedron signed volume = %.17g, want %.17g", canVol, prim.G4TetrahedronSignedVol)
	}

	if len(g.Presets10Cases) != 10 {
		t.Fatalf("expected 10 presets in golden v2, got %d", len(g.Presets10Cases))
	}

	canPt := vec3FromArr(prim.G1Point)
	canDir := vec3FromArr(prim.G1Direction)
	canQuat := quatFromArr(prim.G2QuatNegHemisphereXYZW)
	canDQDT := quatFromArr(prim.G2CubicSplineDQDTXYZW)
	canNorm := vec3FromArr(prim.G3Normal)
	canTan := vec4FromArr(prim.G3TangentXYZW)

	for _, preset := range AllPresets() {
		tc, ok := g.Presets10Cases[string(preset)]
		if !ok {
			t.Fatalf("missing preset %q in golden v2", preset)
		}
		t.Run(string(preset), func(t *testing.T) {
			err := WithCoordSystem(preset, func(bt BasisTransform) error {
				wantBasis := mat3FromRows(tc.ToCanonicalBasis)
				for i := range 9 {
					if !almostEqualTol(bt.ToCanonicalBasis[i], wantBasis[i], tol) {
						t.Fatalf("ToCanonicalBasis[%d] = %v, want %v", i, bt.ToCanonicalBasis[i], wantBasis[i])
					}
				}
				if !almostEqualTol(bt.Det, tc.Det, tol) {
					t.Fatalf("Det = %v, want %v", bt.Det, tc.Det)
				}
				if !almostEqualTol(bt.MetersPerUnit, tc.MetersPerUnit, tol) {
					t.Fatalf("MetersPerUnit = %v, want %v", bt.MetersPerUnit, tc.MetersPerUnit)
				}
				if bt.FlipsWinding != tc.FlipsWinding ||
					bt.FlipsUvV != tc.FlipsUvV ||
					bt.FlipsTangentW != tc.FlipsTangentW ||
					bt.FlipsNormalG != tc.FlipsNormalG {
					t.Fatalf("flags mismatch: got (winding=%v uv=%v tanW=%v normG=%v) want (%v %v %v %v)",
						bt.FlipsWinding, bt.FlipsUvV, bt.FlipsTangentW, bt.FlipsNormalG,
						tc.FlipsWinding, tc.FlipsUvV, tc.FlipsTangentW, tc.FlipsNormalG)
				}

				// Forward (canonical -> preset) exact parity against golden v2
				gotPtInPreset := bt.FromCanonicalPoint(canPt)
				assertVec3Near(t, "point_in_preset", gotPtInPreset, vec3FromArr(tc.PointInPreset), tol)

				gotDirInPreset := bt.FromCanonicalDirection(canDir)
				assertVec3Near(t, "direction_in_preset", gotDirInPreset, vec3FromArr(tc.DirectionInPreset), tol)

				gotQuatInPreset := bt.FromCanonicalQuaternionXYZW(canQuat)
				assertQuatNear(t, "quat_neg_hemisphere_in_preset", gotQuatInPreset, quatFromArr(tc.QuatNegHemisphereInPreset), tol)
				if gotQuatInPreset.W >= 0 {
					t.Fatalf("negative hemisphere w < 0 was not preserved: got w=%v", gotQuatInPreset.W)
				}

				gotDQDTInPreset := bt.FromCanonicalQuaternionXYZW(canDQDT)
				assertQuatNear(t, "cubicspline_dq_dt_in_preset", gotDQDTInPreset, quatFromArr(tc.CubicSplineDQDTInPreset), tol)

				gotNormInPreset := bt.FromCanonicalNormal(canNorm)
				assertVec3Near(t, "normal_in_preset", gotNormInPreset, vec3FromArr(tc.NormalInPreset), tol)

				gotTanInPreset := bt.FromCanonicalTangent(canTan)
				assertVec4Near(t, "tangent_in_preset", gotTanInPreset, vec4FromArr(tc.TangentInPreset), tol)

				// Inverse (preset -> canonical) & INV-04 round-trip identity (< 1e-12)
				assertVec3Near(t, "roundtrip_point", TransformPoint(bt, gotPtInPreset), canPt, tol)
				assertVec3Near(t, "roundtrip_dir", TransformDirection(bt, gotDirInPreset), canDir, tol)
				assertQuatNear(t, "roundtrip_quat", TransformQuaternionXYZW(bt, gotQuatInPreset), canQuat, tol)
				assertQuatNear(t, "roundtrip_dqdt", TransformQuaternionXYZW(bt, gotDQDTInPreset), canDQDT, tol)
				assertVec3Near(t, "roundtrip_normal", TransformNormal(bt, gotNormInPreset), canNorm, tol)
				assertVec4Near(t, "roundtrip_tangent", TransformTangent(bt, gotTanInPreset), canTan, tol)

				// UV and NormalMap G round-trip
				uSrc, vSrc := bt.FromCanonicalUV(0.25, 0.30)
				uCan, vCan := bt.ToCanonicalUV(uSrc, vSrc)
				if !almostEqualTol(uCan, 0.25, tol) || !almostEqualTol(vCan, 0.30, tol) {
					t.Fatalf("UV roundtrip mismatch: got (%v, %v)", uCan, vCan)
				}
				gSrc := bt.FromCanonicalNormalMapG(0.85)
				gCan := bt.ToCanonicalNormalMapG(gSrc)
				if !almostEqualTol(gCan, 0.85, tol) {
					t.Fatalf("NormalMapG roundtrip mismatch: got %v", gCan)
				}

				// Atomic ConvertMeshFromCanonical / ConvertMeshToCanonical on G4 tetrahedron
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
				for i, wantV := range tc.TetrahedronVerticesInPreset {
					assertVec3Near(t, "tet_vertex_in_preset", mesh.Positions[i], vec3FromArr(wantV), tol)
				}
				wantPresetIdx := flattenIndices(tc.TetrahedronIndicesInPreset)
				for i := range wantPresetIdx {
					if mesh.Indices[i] != wantPresetIdx[i] {
						t.Fatalf("tet_index_in_preset[%d] = %d, want %d", i, mesh.Indices[i], wantPresetIdx[i])
					}
				}

				// Convert back to Canonical and verify INV-04 & positive signed volume
				if cErr := bt.ConvertMeshToCanonical(&mesh); cErr != nil {
					t.Fatalf("ConvertMeshToCanonical: %v", cErr)
				}
				for i := range canTetVerts {
					assertVec3Near(t, "tet_vertex_roundtrip", mesh.Positions[i], canTetVerts[i], tol)
					assertVec3Near(t, "tet_normal_roundtrip", mesh.Normals[i], canNorm, tol)
					assertVec4Near(t, "tet_tangent_roundtrip", mesh.Tangents[i], canTan, tol)
				}
				for i := range canTetIndices {
					if mesh.Indices[i] != canTetIndices[i] {
						t.Fatalf("tet_index_roundtrip[%d] = %d, want %d", i, mesh.Indices[i], canTetIndices[i])
					}
				}
				rtVol := SignedVolume(mesh.Positions, mesh.Indices)
				if !almostEqualTol(rtVol, prim.G4TetrahedronSignedVol, tol) || rtVol <= 0 {
					t.Fatalf("roundtrip signed volume = %.17g, want %.17g", rtVol, prim.G4TetrahedronSignedVol)
				}
				return nil
			})
			if err != nil {
				t.Fatalf("WithCoordSystem(%q) failed: %v", preset, err)
			}
		})
	}
}

func TestGoldenV2_G3_NonUniformMirroredAffine(t *testing.T) {
	g := loadGoldenV2(t)
	tc := g.G3NonUniformMirrored
	m := mat3FromRows(tc.MatrixRowMajor3x3)

	if !almostEqualTol(m.Det(), tc.Det, tolF64) {
		t.Fatalf("G3 det = %.17g, want %.17g", m.Det(), tc.Det)
	}

	gotNormal := TransformNormalAffine(m, vec3FromArr(tc.InputNormal))
	assertVec3Near(t, "G3_normal", gotNormal, vec3FromArr(tc.ExpectedNormal), tolF64)

	gotTangent := TransformTangentAffine(m, vec4FromArr(tc.InputTangentXYZW), false)
	assertVec4Near(t, "G3_tangent", gotTangent, vec4FromArr(tc.ExpectedTangentXYZW), tolF64)

	// When UV V is also flipped, reflection (-1) * V-flip (-1) cancels -> w' = +1
	gotTangentFlippedV := TransformTangentAffine(m, vec4FromArr(tc.InputTangentXYZW), true)
	if !almostEqualTol(gotTangentFlippedV.W, 1.0, tolF64) {
		t.Fatalf("G3_tangent with flipUVV=true: got w=%v, want +1", gotTangentFlippedV.W)
	}
}

func TestGoldenV2_G4_TopLeftNormalMap_INV02(t *testing.T) {
	g := loadGoldenV2(t)
	tc := g.G4TopLeftNormalMap

	n := vec3FromArr(tc.QuadNormal)
	ts := vec3FromArr(tc.SampleTangentSpaceNormal)

	unmirrored := PerturbTopLeftNormalMap(n, vec4FromArr(tc.QuadTangentUnmirroredXYZW), ts)
	assertVec3Near(t, "G4_unmirrored", unmirrored, vec3FromArr(tc.ExpectedWorldNormalUnmirror), tolF64)
	if unmirrored.Y <= 0 {
		t.Fatalf("INV-02 violation: Top-Left OpenGL +Y normal map must yield world normal Y > 0, got %v", unmirrored.Y)
	}

	mirrored := PerturbTopLeftNormalMap(n, vec4FromArr(tc.QuadTangentMirroredXYZW), ts)
	assertVec3Near(t, "G4_mirrored", mirrored, vec3FromArr(tc.ExpectedWorldNormalMirror), tolF64)
}

func TestGoldenV2_G5_CameraAndProjections(t *testing.T) {
	g := loadGoldenV2(t)

	for _, tc := range g.LookAtRHCases {
		t.Run("lookat/"+tc.Name, func(t *testing.T) {
			view, right, camUp, fwd := LookAtRH(vec3FromArr(tc.Eye), vec3FromArr(tc.Target), vec3FromArr(tc.Up))
			assertMat4Near(t, "view", view, tc.ExpectedViewColMajor)
			assertVec3Near(t, "right", right, vec3FromArr(tc.ExpectedCamBasis.Right), tolF64)
			assertVec3Near(t, "up", camUp, vec3FromArr(tc.ExpectedCamBasis.Up), tolF64)
			assertVec3Near(t, "forward", fwd, vec3FromArr(tc.ExpectedCamBasis.Forward), tolF64)
		})
	}

	for _, tc := range g.PerspectiveRHZOCases {
		t.Run("persp_zo/"+tc.Name, func(t *testing.T) {
			proj := PerspectiveRHZO(tc.FovYRad, tc.Aspect, tc.ZNear, tc.ZFar)
			assertMat4Near(t, "proj", proj, tc.ExpectedProjColMajor)
			if !almostEqualTol(projectClipZ(proj, -tc.ZNear), tc.NDCZAtNear, tolF64) {
				t.Fatalf("ndc_z_at_near mismatch")
			}
			if !almostEqualTol(projectClipZ(proj, -tc.ZFar), tc.NDCZAtFar, tolF64) {
				t.Fatalf("ndc_z_at_far mismatch")
			}
		})
	}

	for _, tc := range g.PerspectiveRHRevZCases {
		t.Run("persp_revz/"+tc.Name, func(t *testing.T) {
			proj := PerspectiveRHRevZ(tc.FovYRad, tc.Aspect, tc.ZNear, tc.ZFar)
			assertMat4Near(t, "proj_revz", proj, tc.ExpectedProjColMajor)
			if !almostEqualTol(projectClipZ(proj, -tc.ZNear), tc.NDCZAtNear, tolF64) {
				t.Fatalf("revz ndc_z_at_near mismatch")
			}
			if !almostEqualTol(projectClipZ(proj, -tc.ZFar), tc.NDCZAtFar, tolF64) {
				t.Fatalf("revz ndc_z_at_far mismatch")
			}
		})
	}

	for _, tc := range g.OrthoRHZOCases {
		t.Run("ortho_zo/"+tc.Name, func(t *testing.T) {
			proj := OrthoRHZO(tc.Left, tc.Right, tc.Bottom, tc.Top, tc.ZNear, tc.ZFar)
			assertMat4Near(t, "ortho", proj, tc.ExpectedProjColMajor)
			if !almostEqualTol(projectClipZ(proj, -tc.ZNear), tc.NDCZAtNear, tolF64) {
				t.Fatalf("ortho ndc_z_at_near mismatch")
			}
			if !almostEqualTol(projectClipZ(proj, -tc.ZFar), tc.NDCZAtFar, tolF64) {
				t.Fatalf("ortho ndc_z_at_far mismatch")
			}
		})
	}

	for _, tc := range g.LookAtYawNegZCases {
		t.Run("yaw/"+tc.Name, func(t *testing.T) {
			yaw := LookAtYawNegZ(tc.DX, tc.DZ)
			if !almostEqualTol(math.Sin(yaw), math.Sin(tc.ExpectedYawRad), tolF64) ||
				!almostEqualTol(math.Cos(yaw), math.Cos(tc.ExpectedYawRad), tolF64) {
				t.Fatalf("LookAtYawNegZ(%v,%v) = %v, want %v", tc.DX, tc.DZ, yaw, tc.ExpectedYawRad)
			}
			rx, rz := RotateY(0, -1, yaw)
			assertVec3Near(t, "rotated_forward", Vec3{X: rx, Y: 0, Z: rz}, vec3FromArr(tc.ExpectedRotatedForward), tolF64)
		})
	}

	for _, tc := range g.EulerCases {
		t.Run("euler/"+tc.Name, func(t *testing.T) {
			q, err := EulerToQuatXYZW(tc.EulerRad[0], tc.EulerRad[1], tc.EulerRad[2], tc.Order)
			if err != nil {
				t.Fatalf("EulerToQuatXYZW: %v", err)
			}
			assertQuatNear(t, "euler_quat", q, quatFromArr(tc.ExpectedQuatXYZW), tolF64)
		})
	}

	// G5 rolled & pitched camera + OpenCV similarity transform check
	g5 := g.G5RolledPitchedCamera
	view, right, camUp, fwd := LookAtRH(vec3FromArr(g5.Eye), vec3FromArr(g5.Target), vec3FromArr(g5.Up))
	assertMat4Near(t, "G5_view", view, g5.ExpectedViewColMajor)
	assertVec3Near(t, "G5_right", right, vec3FromArr(g5.ExpectedCamBasis.Right), tolF64)
	assertVec3Near(t, "G5_up", camUp, vec3FromArr(g5.ExpectedCamBasis.Up), tolF64)
	assertVec3Near(t, "G5_forward", fwd, vec3FromArr(g5.ExpectedCamBasis.Forward), tolF64)

	projStd := PerspectiveRHZO(math.Pi/3.0, 16.0/9.0, 0.1, 500.0)
	assertMat4Near(t, "G5_proj_stdz", projStd, g5.ExpectedProjStdZColMaj)
	projRev := PerspectiveRHRevZ(math.Pi/3.0, 16.0/9.0, 0.1, 500.0)
	assertMat4Near(t, "G5_proj_revz", projRev, g5.ExpectedProjRevZColMaj)

	btCV, err := NewBasisTransformForPreset(PresetOpenCV)
	if err != nil {
		t.Fatalf("NewBasisTransformForPreset(OpenCV): %v", err)
	}
	viewCV := btCV.FromCanonicalMat4(view)
	for r := range 3 {
		for c := range 3 {
			got := viewCV[c*4+r]
			want := g5.ExpectedOpenCVRRowMaj[r][c]
			if !almostEqualTol(got, want, tolF64) {
				t.Fatalf("G5_opencv_R[%d][%d] = %.17g, want %.17g", r, c, got, want)
			}
		}
	}
	assertVec3Near(t, "G5_opencv_t", Vec3{X: viewCV[12], Y: viewCV[13], Z: viewCV[14]}, vec3FromArr(g5.ExpectedOpenCVT), tolF64)
	// Round-trip Mat4 similarity transform
	viewRT := btCV.ToCanonicalMat4(viewCV)
	assertMat4Near(t, "G5_view_roundtrip", viewRT, g5.ExpectedViewColMajor)
}

func TestGoldenV2_G6_Fixed64_LWC_And_ExtendedInvariants(t *testing.T) {
	g := loadGoldenV2(t)

	// G6: Fixed64 Q32.32 bit-exact toward-zero truncation (INV-05)
	for _, tc := range g.G6Fixed64Cases {
		got := Fixed64ToInt(tc.RawI64)
		if got != tc.ExpectedToInt {
			t.Fatalf("Fixed64ToInt(%s, %d) = %d, want %d", tc.Name, tc.RawI64, got, tc.ExpectedToInt)
		}
	}

	// G6: LWC double-precision rebasing before float32 cast
	lwc := g.G6LWCRebasing
	for i := range 3 {
		got := float32(lwc.EntityWorldM[i] - lwc.WorldOriginM[i])
		if got != lwc.ExpectedLocalF32[i] {
			t.Fatalf("LWC local[%d] = %v, want %v", i, got, lwc.ExpectedLocalF32[i])
		}
	}

	// INV-06: EnvMap longitude kPlusXAtHalf
	for _, tc := range g.ExtendedSpatialInvar.INV06EnvMapCases {
		u, v := EnvMapDirToUV(vec3FromArr(tc.Dir))
		if !almostEqualTol(u, tc.ExpectedU, tolF64) || !almostEqualTol(v, tc.ExpectedV, tolF64) {
			t.Fatalf("INV-06 %s: got (%v, %v), want (%v, %v)", tc.Name, u, v, tc.ExpectedU, tc.ExpectedV)
		}
	}

	// INV-07: Light travel dir antiparallel to to_light_dir
	for _, tc := range g.ExtendedSpatialInvar.INV07LightCases {
		d := Dot(vec3FromArr(tc.LightTravelDir), vec3FromArr(tc.ToLightDir))
		if !almostEqualTol(d, tc.ExpectedDot, tolF64) {
			t.Fatalf("INV-07 %s: dot = %v, want %v", tc.Name, d, tc.ExpectedDot)
		}
	}

	// INV-08: Pixel center (+0.5) -> UV -> NDC Y-Up
	for _, tc := range g.ExtendedSpatialInvar.INV08PixelCases {
		u, v := PixelCenterToUV(tc.PX, tc.PY, tc.Width, tc.Height)
		if !almostEqualTol(u, tc.ExpectedUV[0], tolF64) || !almostEqualTol(v, tc.ExpectedUV[1], tolF64) {
			t.Fatalf("INV-08 pixel (%d,%d) UV: got (%v,%v), want %v", tc.PX, tc.PY, u, v, tc.ExpectedUV)
		}
		ndcX, ndcY := UVToNDCYUp(u, v)
		if !almostEqualTol(ndcX, tc.ExpectedNDCYUp[0], tolF64) || !almostEqualTol(ndcY, tc.ExpectedNDCYUp[1], tolF64) {
			t.Fatalf("INV-08 pixel (%d,%d) NDC: got (%v,%v), want %v", tc.PX, tc.PY, ndcX, ndcY, tc.ExpectedNDCYUp)
		}
	}
}

func TestNegativeMutations_NEG310_02(t *testing.T) {
	g := loadGoldenV2(t)

	// 1. Omitting winding swap on det < 0 preset (UnrealLHZUpCm) must invert signed volume (< 0)
	btUE, err := NewBasisTransformForPreset(PresetUnrealLHZUpCm)
	if err != nil {
		t.Fatalf("NewBasisTransformForPreset: %v", err)
	}
	ueCase := g.Presets10Cases[string(PresetUnrealLHZUpCm)]
	verts := make([]Vec3, len(ueCase.TetrahedronVerticesInPreset))
	for i, v := range ueCase.TetrahedronVerticesInPreset {
		verts[i] = btUE.ToCanonicalPoint(vec3FromArr(v))
	}
	unswappedIndices := flattenIndices(ueCase.TetrahedronIndicesInPreset)
	if vol := SignedVolume(verts, unswappedIndices); vol >= 0 {
		t.Fatalf("NEG-310-02: expected negative signed volume when winding swap is omitted on det=-1 preset, got %v", vol)
	}

	// 2. Omitting sign(det) on G3 det=-3 normal must oppose expected normal
	g3 := g.G3NonUniformMirrored
	m := mat3FromRows(g3.MatrixRowMajor3x3)
	wrongNormal := Normalize(m.Cofactor().MulVec3(vec3FromArr(g3.InputNormal)))
	wantNormal := vec3FromArr(g3.ExpectedNormal)
	if Dot(wrongNormal, wantNormal) > -0.999999 {
		t.Fatalf("NEG-310-02: omitting sign(det) on det=-3 cofactor must negate normal")
	}

	// 3. Arithmetic right shift fails G6 -0.5 case while Fixed64ToInt succeeds
	const negHalfRaw = int64(-2147483648)
	if (negHalfRaw >> 32) == int64(Fixed64ToInt(negHalfRaw)) {
		t.Fatalf("NEG-310-02: arithmetic shift must differ from toward-zero truncation on -0.5")
	}

	// 4. Mesh validation fail-closed checks
	if err := TransformMeshIndices([]uint32{0, 1}, true); !errors.Is(err, ErrInvalidMesh) {
		t.Fatalf("expected ErrInvalidMesh for non-multiple-of-3 indices, got %v", err)
	}
	if err := ConvertMeshToCanonical(btUE, nil); !errors.Is(err, ErrInvalidMesh) {
		t.Fatalf("expected ErrInvalidMesh for nil mesh, got %v", err)
	}
	badMesh := &MeshBuffers{
		Positions: []Vec3{{0, 0, 0}, {1, 0, 0}, {0, 1, 0}},
		Normals:   []Vec3{{0, 0, 1}},
		Indices:   []uint32{0, 1, 2},
	}
	if err := ConvertMeshToCanonical(btUE, badMesh); !errors.Is(err, ErrInvalidMesh) {
		t.Fatalf("expected ErrInvalidMesh for normals length mismatch, got %v", err)
	}
	oobMesh := &MeshBuffers{
		Positions: []Vec3{{0, 0, 0}, {1, 0, 0}, {0, 1, 0}},
		Indices:   []uint32{0, 1, 9},
	}
	if err := ConvertMeshToCanonical(btUE, oobMesh); !errors.Is(err, ErrInvalidMesh) {
		t.Fatalf("expected ErrInvalidMesh for OOB index, got %v", err)
	}
	emptyPosWithIdx := &MeshBuffers{
		Positions: nil,
		Indices:   []uint32{0, 1, 2},
	}
	if err := ConvertMeshToCanonical(btUE, emptyPosWithIdx); !errors.Is(err, ErrInvalidMesh) {
		t.Fatalf("expected ErrInvalidMesh for empty positions with non-empty indices, got %v", err)
	}
	maxUint32Idx := &MeshBuffers{
		Positions: []Vec3{{0, 0, 0}, {1, 0, 0}, {0, 1, 0}},
		Indices:   []uint32{0, 1, math.MaxUint32},
	}
	if err := ConvertMeshToCanonical(btUE, maxUint32Idx); !errors.Is(err, ErrInvalidMesh) {
		t.Fatalf("expected ErrInvalidMesh for MaxUint32 index, got %v", err)
	}
	if err := ConvertMeshToCanonical(btUE, &MeshBuffers{}); err != nil {
		t.Fatalf("expected empty mesh to pass validation, got %v", err)
	}

	// 5. WithCoordSystem & WithConvention nil callback / invalid preset fail-closed
	if err := WithCoordSystem(PresetUnrealLHZUpCm, nil); !errors.Is(err, ErrNilCallback) {
		t.Fatalf("expected ErrNilCallback, got %v", err)
	}
	if err := WithCoordSystem("InvalidPreset", func(BasisTransform) error { return nil }); !errors.Is(err, ErrUnknownPreset) {
		t.Fatalf("expected ErrUnknownPreset, got %v", err)
	}
	if err := WithConvention(Convention{Handedness: "Bad"}, func(BasisTransform) error { return nil }); !errors.Is(err, ErrInvalidConvention) {
		t.Fatalf("expected ErrInvalidConvention, got %v", err)
	}
}

func TestHardening_SignedVolume_And_LookAtRH_DegenerateGuards(t *testing.T) {
	// SignedVolume guards: must return 0 cleanly without panicking on OOB / MaxUint32 / non-multiple-of-3 indices.
	verts := []Vec3{{0, 0, 0}, {1, 0, 0}, {0, 1, 0}, {0, 0, 1}}
	if got := SignedVolume(verts, []uint32{0, 1, 2, 3}); got != 0 {
		t.Fatalf("SignedVolume non-multiple-of-3 indices = %v, want 0", got)
	}
	if got := SignedVolume(verts, []uint32{0, 1, 99}); got != 0 {
		t.Fatalf("SignedVolume OOB index = %v, want 0", got)
	}
	if got := SignedVolume(verts, []uint32{0, 1, math.MaxUint32}); got != 0 {
		t.Fatalf("SignedVolume MaxUint32 index = %v, want 0", got)
	}
	if got := SignedVolume(nil, []uint32{0, 1, 2}); got != 0 {
		t.Fatalf("SignedVolume empty positions = %v, want 0", got)
	}

	// LookAtRH degenerate guards: eye == target, zero up, and forward || up must produce finite orthonormal RH bases (Det3 == +1).
	degenerateCases := []struct {
		name        string
		eye         Vec3
		target      Vec3
		up          Vec3
		wantForward Vec3
		wantRight   Vec3
		wantCamUp   Vec3
	}{
		{
			name:        "eye_equals_target_canonical_up",
			eye:         Vec3{X: 3, Y: 4, Z: 5},
			target:      Vec3{X: 3, Y: 4, Z: 5},
			up:          Vec3{X: 0, Y: 1, Z: 0},
			wantForward: Vec3{X: 0, Y: 0, Z: -1},
			wantRight:   Vec3{X: 1, Y: 0, Z: 0},
			wantCamUp:   Vec3{X: 0, Y: 1, Z: 0},
		},
		{
			name:        "eye_equals_target_zero_up",
			eye:         Vec3{X: 1, Y: 2, Z: 3},
			target:      Vec3{X: 1, Y: 2, Z: 3},
			up:          Vec3{},
			wantForward: Vec3{X: 0, Y: 0, Z: -1},
			wantRight:   Vec3{X: 0, Y: -1, Z: 0},
			wantCamUp:   Vec3{X: 1, Y: 0, Z: 0},
		},
		{
			name:        "look_straight_up_collinear_up",
			eye:         Vec3{X: 0, Y: 0, Z: 0},
			target:      Vec3{X: 0, Y: 5, Z: 0},
			up:          Vec3{X: 0, Y: 1, Z: 0},
			wantForward: Vec3{X: 0, Y: 1, Z: 0},
			wantRight:   Vec3{X: -1, Y: 0, Z: 0},
			wantCamUp:   Vec3{X: 0, Y: 0, Z: -1},
		},
		{
			name:        "look_straight_down_collinear_up",
			eye:         Vec3{X: 0, Y: 5, Z: 0},
			target:      Vec3{X: 0, Y: 0, Z: 0},
			up:          Vec3{X: 0, Y: 1, Z: 0},
			wantForward: Vec3{X: 0, Y: -1, Z: 0},
			wantRight:   Vec3{X: 1, Y: 0, Z: 0},
			wantCamUp:   Vec3{X: 0, Y: 0, Z: -1},
		},
		{
			name:        "look_neg_z_collinear_up",
			eye:         Vec3{X: 0, Y: 0, Z: 5},
			target:      Vec3{X: 0, Y: 0, Z: 0},
			up:          Vec3{X: 0, Y: 0, Z: -1},
			wantForward: Vec3{X: 0, Y: 0, Z: -1},
			wantRight:   Vec3{X: 0, Y: -1, Z: 0},
			wantCamUp:   Vec3{X: 1, Y: 0, Z: 0},
		},
	}

	for _, tc := range degenerateCases {
		t.Run(tc.name, func(t *testing.T) {
			view, right, camUp, fwd := LookAtRH(tc.eye, tc.target, tc.up)
			assertVec3Near(t, "forward", fwd, tc.wantForward, tolF64)
			assertVec3Near(t, "right", right, tc.wantRight, tolF64)
			assertVec3Near(t, "camUp", camUp, tc.wantCamUp, tolF64)

			back := Vec3{X: -fwd.X, Y: -fwd.Y, Z: -fwd.Z}
			if det := Det3(right, camUp, back); !almostEqualTol(det, 1.0, tolF64) {
				t.Fatalf("expected RH orthonormal Det3=+1, got %v", det)
			}
			for i, v := range view {
				if math.IsNaN(v) || math.IsInf(v, 0) {
					t.Fatalf("view[%d] is non-finite: %v", i, v)
				}
			}
		})
	}
}

func BenchmarkLookAtYawNegZ(b *testing.B) {
	b.ReportAllocs()
	var sink float64
	for range b.N {
		yaw := LookAtYawNegZ(1.0, -1.0)
		rx, rz := RotateY(0, -1, yaw)
		sink += rx + rz
	}
	if sink == 0 {
		b.Fatal("unexpected zero sink")
	}
}

func BenchmarkBasisTransformHotPath(b *testing.B) {
	bt, err := NewBasisTransformForPreset(PresetUnrealLHZUpCm)
	if err != nil {
		b.Fatal(err)
	}
	p := Vec3{X: -410, Y: 130, Z: -270}
	d := Vec3{X: -0.45, Y: 0.37, Z: -0.81}
	n := Vec3{X: 0.52, Y: 0.42, Z: 0.73}
	t4 := Vec4{X: -0.52, Y: 0.84, Z: -0.10, W: -1.0}
	q := Quat{X: 0.25, Y: -0.35, Z: 0.45, W: -0.78}

	b.ReportAllocs()
	b.ResetTimer()
	var sink float64
	for range b.N {
		p2 := TransformPoint(bt, p)
		d2 := TransformDirection(bt, d)
		n2 := TransformNormal(bt, n)
		t2 := TransformTangent(bt, t4)
		q2 := TransformQuaternionXYZW(bt, q)
		sink += p2.X + d2.Y + n2.Z + t2.W + q2.W
	}
	if sink == 0 {
		b.Fatal("unexpected zero sink")
	}
}

func BenchmarkTransformAffineG3(b *testing.B) {
	m := Mat3{
		-0.9615096555207936, -0.9345325903879915, -0.6089112883519822,
		-0.37850592944509104, 1.7550581834971255, -0.4077604530595701,
		-1.087305129076099, 0.21545210614538018, 0.6804105053849355,
	}
	n := Vec3{X: 0.42163702135578396, Y: 0.7378647873726218, Z: -0.5270462766947299}
	t4 := Vec4{X: 0.8432740427115678, Y: -0.10540925533894598, Z: 0.5270462766947299, W: 1.0}

	b.ReportAllocs()
	b.ResetTimer()
	var sink float64
	for range b.N {
		n2 := TransformNormalAffine(m, n)
		t2 := TransformTangentAffine(m, t4, false)
		sink += n2.X + t2.W
	}
	if sink == 0 {
		b.Fatal("unexpected zero sink")
	}
}

func BenchmarkWithCoordSystem(b *testing.B) {
	p := Vec3{X: -410, Y: 130, Z: -270}
	b.ReportAllocs()
	b.ResetTimer()
	var sink float64
	for range b.N {
		if err := WithCoordSystem(PresetUnrealLHZUpCm, func(bt BasisTransform) error {
			out := bt.ToCanonicalPoint(p)
			sink += out.X + out.Y + out.Z
			return nil
		}); err != nil {
			b.Fatal(err)
		}
	}
	if sink == 0 {
		b.Fatal("unexpected zero sink")
	}
}

func BenchmarkConvertMeshToCanonical(b *testing.B) {
	bt, err := NewBasisTransformForPreset(PresetUnrealLHZUpCm)
	if err != nil {
		b.Fatal(err)
	}
	mesh := MeshBuffers{
		Positions: []Vec3{{-30, 10, -20}, {10, 140, 10}, {-20, 30, 150}, {-160, 20, 30}},
		Normals:   []Vec3{{0, 0, 1}, {0, 0, 1}, {0, 0, 1}, {0, 0, 1}},
		Tangents:  []Vec4{{1, 0, 0, 1}, {1, 0, 0, 1}, {1, 0, 0, 1}, {1, 0, 0, 1}},
		UVs:       [][2]float64{{0, 0}, {1, 0}, {0, 1}, {1, 1}},
		Indices:   []uint32{0, 1, 2, 0, 3, 1, 1, 3, 2, 2, 3, 0},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := bt.ConvertMeshToCanonical(&mesh); err != nil {
			b.Fatal(err)
		}
		if err := bt.ConvertMeshFromCanonical(&mesh); err != nil {
			b.Fatal(err)
		}
	}
}
