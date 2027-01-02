package coord

import (
	"encoding/json"
	"math"
	"testing"
)

func TestConventionUnmarshalJSONFailClosed(t *testing.T) {
	t.Parallel()

	var c Convention
	if err := json.Unmarshal([]byte(`{"handedness":"RightHanded","up":"+Y","forward":"-Z","unknown_field":1}`), &c); err == nil {
		t.Fatal("expected Convention.UnmarshalJSON to reject unknown fields fail-closed")
	}
	canon, err := PresetDervGenCanonical.Convention()
	if err != nil {
		t.Fatalf("PresetDervGenCanonical: %v", err)
	}
	raw, err := json.Marshal(canon)
	if err != nil {
		t.Fatalf("marshal canonical convention: %v", err)
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("expected valid Convention JSON to unmarshal, got %v", err)
	}
}

func TestLookAtPerspectiveAndColmapFailClosed(t *testing.T) {
	t.Parallel()

	nan := math.NaN()
	view, _, _, _ := LookAtRH(Vec3{X: 0, Y: 0, Z: 5}, Vec3{X: 0, Y: 0, Z: 0}, Vec3{X: nan, Y: 1, Z: 0})
	for i, v := range view {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			t.Fatalf("LookAtRH produced non-finite element [%d]=%v on NaN up", i, v)
		}
	}
	if PerspectiveRHZO(0, 1.5, 0.1, 100) != mat4Identity() {
		t.Fatal("expected PerspectiveRHZO(fov=0) to fail closed to identity")
	}
	if PerspectiveRHRevZ(math.Pi, 1.5, 0.1, 100) != mat4Identity() {
		t.Fatal("expected PerspectiveRHRevZ(fov=pi) to fail closed to identity")
	}
	if u, v := PixelCenterToUV(0, 0, 0, 0); u != 0 || v != 0 {
		t.Fatalf("expected PixelCenterToUV(0,0,0,0)=(0,0), got (%v,%v)", u, v)
	}
	if ColmapToCanonicalC2W(Mat3{1, 0, 0, 0, 1, 0, 0, 0, 1}, Vec3{X: 1, Y: 2, Z: 3}, ExtrinsicsKind("bogus")) != mat4Identity() {
		t.Fatal("expected ColmapToCanonicalC2W to fail closed on unknown ExtrinsicsKind")
	}
}
