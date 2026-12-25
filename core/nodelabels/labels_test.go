package nodelabels

import "testing"

func TestSchemaAndSelector(t *testing.T) {
	s := NewSchema("example.dev")
	hw := s.BuildHardwareLabels("Linux", "amd64", "bwrap", 16, 64, true, "NVIDIA", "RTX 4090")
	if hw[s.KeyGPUModel] != "rtx-4090" || hw[s.KeyOS] != "linux" {
		t.Fatalf("unexpected hardware labels: %+v", hw)
	}
	if _, err := s.SanitizeUserLabels(map[string]string{s.KeyOS: "windows"}); err == nil {
		t.Fatalf("expected error setting read-only system key")
	}
	if _, err := s.SanitizeUserLabels(map[string]string{"tag:admin": "true"}); err == nil {
		t.Fatalf("expected error setting tag:* key")
	}
	merged := s.MergeEffectiveLabels([]string{"gpu", "cloud", "team=render"}, map[string]string{"team": "vfx"}, hw)
	if merged["team"] != "vfx" || merged[s.RolePrefix+"gpu"] != "true" || merged[s.KeyTopologyEnv] != "cloud" {
		t.Fatalf("unexpected merged labels: %+v", merged)
	}
	sel, err := ParseSelector("team=vfx,example.dev/gpu=true,!legacy.example.dev/old")
	if err != nil {
		t.Fatalf("ParseSelector: %v", err)
	}
	if !sel.Match(merged) {
		t.Fatalf("expected selector to match %+v", merged)
	}
}
