// Package coord defines DervGen's canonical cross-language coordinate system
// constants, CoordConvention v2 wire JSON validation, 14 standard presets
// (10 v2 baseline + 4 v2.8 extended DCC/vision presets), pure-function
// invertible BasisTransform, WithCoordSystem boundary scopes, double-precision
// WGS84/ECEF/ENU geodetic transforms, SO(3) Lie algebra, quaternion mirroring
// and sequence unwrapping, and zero-allocation 3D semantic transforms aligned
// with `all-overview/schemas/coordinate_system_contract.v2.json` and
// `all-overview/architecture/coordinate-system-standards.md` (PLAN-0310 / PLAN-0425).
package coord

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
)

// Canonical ecosystem spatial settings (SSOT: coordinate_system_contract.v2.json).
const (
	CanonicalHandedness    = "RightHanded"
	CanonicalUpAxis        = "+Y"
	CanonicalForwardAxis   = "-Z"
	CanonicalAssetFront    = "+Z"
	CanonicalUnit          = "meter"
	CanonicalMetersPerUnit = 1.0
	CanonicalWinding       = "CCW"
	CanonicalDepthRange    = "ZeroToOne"
	CanonicalDepthDir      = "ReversedZ"
	CanonicalClipY         = "Up"
	CanonicalUvOrigin      = "TopLeft"
	CanonicalNormalMapY    = "OpenGLPlusY"
	CanonicalWireQuatOrder = "xyzw"
)

// Supported convention enum values.
const (
	HandednessRight = "RightHanded"
	HandednessLeft  = "LeftHanded"

	AxisPosX = "+X"
	AxisNegX = "-X"
	AxisPosY = "+Y"
	AxisNegY = "-Y"
	AxisPosZ = "+Z"
	AxisNegZ = "-Z"

	FrontFaceCCW = "CCW"
	FrontFaceCW  = "CW"

	UvOriginTopLeft    = "TopLeft"
	UvOriginBottomLeft = "BottomLeft"

	NormalMapYOpenGLPlusY   = "OpenGLPlusY"
	NormalMapYDirectXMinusY = "DirectXMinusY"

	DepthRangeZeroToOne   = "ZeroToOne"
	DepthRangeNegOneToOne = "NegOneToOne"

	DepthDirReversedZ = "ReversedZ"
	DepthDirStandardZ = "StandardZ"

	ClipYUp   = "Up"
	ClipYDown = "Down"
)

// ExtrinsicsKind explicitly distinguishes camera-to-world (c2w) from
// world-to-camera (w2c) camera extrinsics conventions (CT-14 / v2.8).
type ExtrinsicsKind string

// Supported camera extrinsics kinds.
const (
	ExtrinsicsCameraToWorld ExtrinsicsKind = "CameraToWorld"
	ExtrinsicsWorldToCamera ExtrinsicsKind = "WorldToCamera"
)

// String returns the canonical contract name of k.
func (k ExtrinsicsKind) String() string {
	return string(k)
}

// Preset identifies one of the authoritative coordinate system presets
// defined in `schemas/coordinate_system_contract.v2.json`.
type Preset string

// String returns the canonical contract name of p.
func (p Preset) String() string {
	return string(p)
}

// Convention returns the authoritative Convention for preset p.
func (p Preset) Convention() (Convention, error) {
	return PresetConvention(p)
}

// Built-in coordinate system presets (10 v2 baseline + 4 v2.8 extended DCC/vision presets).
const (
	PresetDervGenCanonical    Preset = "DervGenCanonical"
	PresetBlenderZUp          Preset = "BlenderZUp"
	PresetUnrealLHZUpCm       Preset = "UnrealLHZUpCm"
	PresetUnityLHYUp          Preset = "UnityLHYUp"
	PresetOpenCV              Preset = "OpenCV"
	PresetVulkanNDC           Preset = "VulkanNDC"
	PresetDirectX             Preset = "DirectX"
	PresetWoW                 Preset = "WoW"
	PresetOpenUSDDefaultCm    Preset = "OpenUSDDefaultCm"
	PresetGltf2Asset          Preset = "Gltf2Asset"
	PresetMayaRHYUpCm         Preset = "MayaRH_YUp_Cm"
	PresetHoudiniRHYUpRowVec  Preset = "HoudiniRH_YUp_RowVec"
	PresetThreeDsMaxRHZUpInch Preset = "ThreeDsMaxRH_ZUp_Inch"
	PresetColmapOpenCVW2C     Preset = "ColmapOpenCV_W2C"
)

// Sentinel errors returned on invalid coordinate conventions, presets, or mesh inputs.
var (
	ErrInvalidConvention = errors.New("coord: invalid coordinate convention")
	ErrUnknownField      = errors.New("coord: unknown coordinate convention field")
	ErrDegenerateAxes    = errors.New("coord: up and forward axes are collinear")
	ErrUnknownPreset     = errors.New("coord: unknown coordinate preset")
	ErrInvalidMesh       = errors.New("coord: invalid mesh buffers")
	ErrNilCallback       = errors.New("coord: callback function must not be nil")
)

// Convention is the canonical cross-language JSON wire descriptor (v2) for a 3D coordinate system.
// Canonical v2 wire payloads use "front_face" ("CCW"/"CW", not "winding"), omit "unit" when
// meters_per_unit != 1.0, and encode clip depth_range as "ZeroToOne" or "NegOneToOne" matching
// aether (coord_frame.h) and tecton (coord-wire.ts).
type Convention struct {
	Handedness     string         `json:"handedness"`
	Up             string         `json:"up"`
	Forward        string         `json:"forward"`
	AssetFront     string         `json:"asset_front,omitempty"`
	Unit           string         `json:"unit,omitempty"`
	FrontFace      string         `json:"front_face,omitempty"`
	UvOrigin       string         `json:"uv_origin,omitempty"`
	NormalMapY     string         `json:"normal_map_y,omitempty"`
	DepthRange     string         `json:"depth_range,omitempty"`
	DepthDir       string         `json:"depth_dir,omitempty"`
	ClipY          string         `json:"clip_y,omitempty"`
	WireQuatOrder  string         `json:"wire_quat_order,omitempty"`
	ExtrinsicsKind ExtrinsicsKind `json:"extrinsics_kind,omitempty"`
	MetersPerUnit  float64        `json:"meters_per_unit,omitempty"`
}

// UnmarshalJSON enforces strict fail-closed validation (unknown/duplicate key rejection,
// non-collinear axes, and positive meters_per_unit) whenever a Convention is decoded via
// standard encoding/json.
func (c *Convention) UnmarshalJSON(data []byte) error {
	parsed, err := ParseConventionJSON(data)
	if err != nil {
		return err
	}
	*c = parsed
	return nil
}

// AllPresets returns the 10 v2 baseline coordinate presets in contract order without
// heap allocation. Signature is preserved for backward compatibility (X425-03).
func AllPresets() [10]Preset {
	return [10]Preset{
		PresetDervGenCanonical,
		PresetBlenderZUp,
		PresetUnrealLHZUpCm,
		PresetUnityLHYUp,
		PresetOpenCV,
		PresetVulkanNDC,
		PresetDirectX,
		PresetWoW,
		PresetOpenUSDDefaultCm,
		PresetGltf2Asset,
	}
}

// AllPresetsV28 returns all 14 v2.8 coordinate presets (the 10 v2 baseline presets
// followed by the 4 v2.8 extended DCC/vision presets) without heap allocation.
func AllPresetsV28() [14]Preset {
	return [14]Preset{
		PresetDervGenCanonical,
		PresetBlenderZUp,
		PresetUnrealLHZUpCm,
		PresetUnityLHYUp,
		PresetOpenCV,
		PresetVulkanNDC,
		PresetDirectX,
		PresetWoW,
		PresetOpenUSDDefaultCm,
		PresetGltf2Asset,
		PresetMayaRHYUpCm,
		PresetHoudiniRHYUpRowVec,
		PresetThreeDsMaxRHZUpInch,
		PresetColmapOpenCVW2C,
	}
}

// ParsePreset validates and converts a preset name into a Preset.
func ParsePreset(name string) (Preset, error) {
	p := Preset(name)
	if _, err := PresetConvention(p); err != nil {
		return "", err
	}
	return p, nil
}

// Canonical returns the DervGen canonical coordinate convention
// (Right-Handed, +X Right, +Y Up, -Z Forward, 1.0 m/unit, CCW, TopLeft UV, OpenGL +Y normal map).
func Canonical() Convention {
	return Convention{
		Handedness:    CanonicalHandedness,
		Up:            CanonicalUpAxis,
		Forward:       CanonicalForwardAxis,
		AssetFront:    CanonicalAssetFront,
		Unit:          CanonicalUnit,
		FrontFace:     CanonicalWinding,
		UvOrigin:      CanonicalUvOrigin,
		NormalMapY:    CanonicalNormalMapY,
		DepthRange:    CanonicalDepthRange,
		DepthDir:      CanonicalDepthDir,
		ClipY:         CanonicalClipY,
		WireQuatOrder: CanonicalWireQuatOrder,
		MetersPerUnit: CanonicalMetersPerUnit,
	}
}

// PresetConvention returns the authoritative Convention for any built-in preset
// (all 10 v2 baseline presets and 4 v2.8 extended DCC/vision presets).
func PresetConvention(preset Preset) (Convention, error) {
	switch preset {
	case PresetDervGenCanonical:
		return Canonical(), nil
	case PresetBlenderZUp:
		return Convention{
			Handedness:    HandednessRight,
			Up:            AxisPosZ,
			Forward:       AxisPosY,
			AssetFront:    AxisNegY,
			Unit:          CanonicalUnit,
			FrontFace:     FrontFaceCCW,
			UvOrigin:      UvOriginBottomLeft,
			NormalMapY:    NormalMapYOpenGLPlusY,
			DepthRange:    DepthRangeZeroToOne,
			ClipY:         ClipYUp,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 1.0,
		}, nil
	case PresetUnrealLHZUpCm:
		return Convention{
			Handedness:    HandednessLeft,
			Up:            AxisPosZ,
			Forward:       AxisPosX,
			AssetFront:    AxisPosX,
			FrontFace:     FrontFaceCW,
			UvOrigin:      UvOriginTopLeft,
			NormalMapY:    NormalMapYDirectXMinusY,
			DepthRange:    DepthRangeZeroToOne,
			DepthDir:      DepthDirReversedZ,
			ClipY:         ClipYUp,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 0.01,
		}, nil
	case PresetUnityLHYUp:
		return Convention{
			Handedness:    HandednessLeft,
			Up:            AxisPosY,
			Forward:       AxisPosZ,
			AssetFront:    AxisPosZ,
			Unit:          CanonicalUnit,
			FrontFace:     FrontFaceCW,
			UvOrigin:      UvOriginBottomLeft,
			NormalMapY:    NormalMapYOpenGLPlusY,
			DepthRange:    DepthRangeZeroToOne,
			DepthDir:      DepthDirReversedZ,
			ClipY:         ClipYUp,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 1.0,
		}, nil
	case PresetOpenCV:
		return Convention{
			Handedness:    HandednessRight,
			Up:            AxisNegY,
			Forward:       AxisPosZ,
			Unit:          CanonicalUnit,
			FrontFace:     FrontFaceCCW,
			UvOrigin:      UvOriginTopLeft,
			NormalMapY:    NormalMapYOpenGLPlusY,
			DepthRange:    DepthRangeZeroToOne,
			ClipY:         ClipYDown,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 1.0,
		}, nil
	case PresetVulkanNDC:
		return Convention{
			Handedness:    HandednessRight,
			Up:            AxisPosY,
			Forward:       AxisNegZ,
			AssetFront:    AxisPosZ,
			Unit:          CanonicalUnit,
			FrontFace:     FrontFaceCCW,
			UvOrigin:      UvOriginTopLeft,
			NormalMapY:    NormalMapYOpenGLPlusY,
			DepthRange:    DepthRangeZeroToOne,
			DepthDir:      DepthDirReversedZ,
			ClipY:         ClipYDown,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 1.0,
		}, nil
	case PresetDirectX:
		return Convention{
			Handedness:    HandednessLeft,
			Up:            AxisPosY,
			Forward:       AxisPosZ,
			AssetFront:    AxisPosZ,
			Unit:          CanonicalUnit,
			FrontFace:     FrontFaceCW,
			UvOrigin:      UvOriginTopLeft,
			NormalMapY:    NormalMapYDirectXMinusY,
			DepthRange:    DepthRangeZeroToOne,
			ClipY:         ClipYUp,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 1.0,
		}, nil
	case PresetWoW:
		return Convention{
			Handedness:    HandednessRight,
			Up:            AxisPosZ,
			Forward:       AxisPosX,
			AssetFront:    AxisPosX,
			FrontFace:     FrontFaceCCW,
			UvOrigin:      UvOriginTopLeft,
			NormalMapY:    NormalMapYDirectXMinusY,
			DepthRange:    DepthRangeZeroToOne,
			ClipY:         ClipYUp,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 0.9144,
		}, nil
	case PresetOpenUSDDefaultCm:
		return Convention{
			Handedness:    HandednessRight,
			Up:            AxisPosY,
			Forward:       AxisNegZ,
			AssetFront:    AxisPosZ,
			FrontFace:     FrontFaceCCW,
			UvOrigin:      UvOriginBottomLeft,
			NormalMapY:    NormalMapYOpenGLPlusY,
			DepthRange:    DepthRangeZeroToOne,
			ClipY:         ClipYUp,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 0.01,
		}, nil
	case PresetGltf2Asset:
		return Convention{
			Handedness:    HandednessRight,
			Up:            AxisPosY,
			Forward:       AxisNegZ,
			AssetFront:    AxisPosZ,
			Unit:          CanonicalUnit,
			FrontFace:     FrontFaceCCW,
			UvOrigin:      UvOriginTopLeft,
			NormalMapY:    NormalMapYOpenGLPlusY,
			DepthRange:    DepthRangeZeroToOne,
			ClipY:         ClipYUp,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 1.0,
		}, nil
	case PresetMayaRHYUpCm:
		return Convention{
			Handedness:    HandednessRight,
			Up:            AxisPosY,
			Forward:       AxisNegZ,
			AssetFront:    AxisPosZ,
			FrontFace:     FrontFaceCCW,
			UvOrigin:      UvOriginBottomLeft,
			NormalMapY:    NormalMapYOpenGLPlusY,
			DepthRange:    DepthRangeZeroToOne,
			ClipY:         ClipYUp,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 0.01,
		}, nil
	case PresetHoudiniRHYUpRowVec:
		return Convention{
			Handedness:    HandednessRight,
			Up:            AxisPosY,
			Forward:       AxisNegZ,
			AssetFront:    AxisPosZ,
			Unit:          CanonicalUnit,
			FrontFace:     FrontFaceCCW,
			UvOrigin:      UvOriginBottomLeft,
			NormalMapY:    NormalMapYOpenGLPlusY,
			DepthRange:    DepthRangeZeroToOne,
			ClipY:         ClipYUp,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 1.0,
		}, nil
	case PresetThreeDsMaxRHZUpInch:
		return Convention{
			Handedness:    HandednessRight,
			Up:            AxisPosZ,
			Forward:       AxisPosY,
			AssetFront:    AxisNegY,
			FrontFace:     FrontFaceCCW,
			UvOrigin:      UvOriginBottomLeft,
			NormalMapY:    NormalMapYOpenGLPlusY,
			DepthRange:    DepthRangeZeroToOne,
			ClipY:         ClipYUp,
			WireQuatOrder: CanonicalWireQuatOrder,
			MetersPerUnit: 0.0254,
		}, nil
	case PresetColmapOpenCVW2C:
		return Convention{
			Handedness:     HandednessRight,
			Up:             AxisNegY,
			Forward:        AxisPosZ,
			Unit:           CanonicalUnit,
			FrontFace:      FrontFaceCCW,
			UvOrigin:       UvOriginTopLeft,
			NormalMapY:     NormalMapYOpenGLPlusY,
			DepthRange:     DepthRangeZeroToOne,
			ClipY:          ClipYDown,
			WireQuatOrder:  CanonicalWireQuatOrder,
			ExtrinsicsKind: ExtrinsicsWorldToCamera,
			MetersPerUnit:  1.0,
		}, nil
	default:
		return Convention{}, fmt.Errorf("%w: %q", ErrUnknownPreset, preset)
	}
}

// AxisVector converts a signed cardinal axis string ("+X", "-X", "+Y", "-Y", "+Z", "-Z")
// to its unit Vec3 representation.
func AxisVector(axis string) (Vec3, bool) {
	switch axis {
	case AxisPosX:
		return Vec3{X: 1, Y: 0, Z: 0}, true
	case AxisNegX:
		return Vec3{X: -1, Y: 0, Z: 0}, true
	case AxisPosY:
		return Vec3{X: 0, Y: 1, Z: 0}, true
	case AxisNegY:
		return Vec3{X: 0, Y: -1, Z: 0}, true
	case AxisPosZ:
		return Vec3{X: 0, Y: 0, Z: 1}, true
	case AxisNegZ:
		return Vec3{X: 0, Y: 0, Z: -1}, true
	default:
		return Vec3{}, false
	}
}

// IsCanonical reports whether c matches DervGen's canonical RH +Y Up / -Z Forward
// 1.0 m/unit, CCW, TopLeft UV, OpenGL +Y normal map, ZeroToOne ReversedZ, Y-Up clip convention.
func (c Convention) IsCanonical() bool {
	return c.Handedness == CanonicalHandedness &&
		c.Up == CanonicalUpAxis &&
		c.Forward == CanonicalForwardAxis &&
		(c.AssetFront == "" || c.AssetFront == CanonicalAssetFront) &&
		(c.Unit == "" || c.Unit == CanonicalUnit) &&
		math.Abs(c.MetersPerUnit-CanonicalMetersPerUnit) <= 1e-12 &&
		(c.FrontFace == "" || c.FrontFace == CanonicalWinding) &&
		(c.UvOrigin == "" || c.UvOrigin == CanonicalUvOrigin) &&
		(c.NormalMapY == "" || c.NormalMapY == CanonicalNormalMapY) &&
		(c.DepthRange == "" || c.DepthRange == CanonicalDepthRange) &&
		(c.DepthDir == "" || c.DepthDir == CanonicalDepthDir) &&
		(c.ClipY == "" || c.ClipY == CanonicalClipY) &&
		(c.WireQuatOrder == "" || c.WireQuatOrder == CanonicalWireQuatOrder) &&
		(c.ExtrinsicsKind == "" || c.ExtrinsicsKind == ExtrinsicsCameraToWorld)
}

// Validate verifies that c uses recognized v2 convention values, non-collinear cardinal
// axes, and a finite strictly positive meters_per_unit scale.
func (c Convention) Validate() error {
	if c.Handedness != HandednessRight && c.Handedness != HandednessLeft {
		return fmt.Errorf("%w: unsupported handedness %q", ErrInvalidConvention, c.Handedness)
	}
	upVec, ok := AxisVector(c.Up)
	if !ok {
		return fmt.Errorf("%w: unsupported up axis %q", ErrInvalidConvention, c.Up)
	}
	fwdVec, ok := AxisVector(c.Forward)
	if !ok {
		return fmt.Errorf("%w: unsupported forward axis %q", ErrInvalidConvention, c.Forward)
	}
	if Cross(fwdVec, upVec) == (Vec3{}) {
		return fmt.Errorf("%w: up=%q forward=%q", ErrDegenerateAxes, c.Up, c.Forward)
	}
	if c.AssetFront != "" {
		if _, assetOK := AxisVector(c.AssetFront); !assetOK {
			return fmt.Errorf("%w: unsupported asset_front %q", ErrInvalidConvention, c.AssetFront)
		}
	}
	if math.IsNaN(c.MetersPerUnit) || math.IsInf(c.MetersPerUnit, 0) || c.MetersPerUnit <= 0 {
		return fmt.Errorf("%w: meters_per_unit must be finite and > 0, got %v", ErrInvalidConvention, c.MetersPerUnit)
	}
	if c.Unit != "" {
		if c.Unit != CanonicalUnit {
			return fmt.Errorf("%w: unsupported unit %q (expected %q)", ErrInvalidConvention, c.Unit, CanonicalUnit)
		}
		if math.Abs(c.MetersPerUnit-1.0) > 1e-12 {
			return fmt.Errorf("%w: unit %q conflicts with meters_per_unit=%v", ErrInvalidConvention, c.Unit, c.MetersPerUnit)
		}
	}
	if c.FrontFace != "" && c.FrontFace != FrontFaceCCW && c.FrontFace != FrontFaceCW {
		return fmt.Errorf("%w: unsupported front_face %q", ErrInvalidConvention, c.FrontFace)
	}
	if c.UvOrigin != "" && c.UvOrigin != UvOriginTopLeft && c.UvOrigin != UvOriginBottomLeft {
		return fmt.Errorf("%w: unsupported uv_origin %q", ErrInvalidConvention, c.UvOrigin)
	}
	if c.NormalMapY != "" && c.NormalMapY != NormalMapYOpenGLPlusY && c.NormalMapY != NormalMapYDirectXMinusY {
		return fmt.Errorf("%w: unsupported normal_map_y %q", ErrInvalidConvention, c.NormalMapY)
	}
	if c.DepthRange != "" && c.DepthRange != DepthRangeZeroToOne && c.DepthRange != DepthRangeNegOneToOne {
		return fmt.Errorf("%w: unsupported depth_range %q", ErrInvalidConvention, c.DepthRange)
	}
	if c.DepthDir != "" && c.DepthDir != DepthDirReversedZ && c.DepthDir != DepthDirStandardZ {
		return fmt.Errorf("%w: unsupported depth_dir %q", ErrInvalidConvention, c.DepthDir)
	}
	if c.ClipY != "" && c.ClipY != ClipYUp && c.ClipY != ClipYDown {
		return fmt.Errorf("%w: unsupported clip_y %q", ErrInvalidConvention, c.ClipY)
	}
	if c.WireQuatOrder != "" && c.WireQuatOrder != CanonicalWireQuatOrder {
		return fmt.Errorf("%w: unsupported wire_quat_order %q (must be %q)", ErrInvalidConvention, c.WireQuatOrder, CanonicalWireQuatOrder)
	}
	if c.ExtrinsicsKind != "" && c.ExtrinsicsKind != ExtrinsicsCameraToWorld && c.ExtrinsicsKind != ExtrinsicsWorldToCamera {
		return fmt.Errorf("%w: unsupported extrinsics_kind %q", ErrInvalidConvention, c.ExtrinsicsKind)
	}
	return nil
}

// ParseConventionJSON parses and strictly validates a CoordConvention v2 JSON object.
//
// It fails closed on empty or non-object JSON (including "null", "[]", and "{}"),
// explicit null or empty-string field values, missing required keys ("handedness",
// "up", "forward"), duplicate keys, trailing JSON garbage, non-positive meters_per_unit,
// or collinear axes. Unknown or legacy keys (such as upAxis, forwardAxis, upVector,
// forwardVector, or unregistered aliases like "winding" instead of "front_face")
// wrap ErrUnknownField; syntax, type, null, and semantic validation errors wrap
// ErrInvalidConvention (or ErrDegenerateAxes for collinear axes).
func ParseConventionJSON(raw []byte) (Convention, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return Convention{}, fmt.Errorf("%w: empty JSON payload", ErrInvalidConvention)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return Convention{}, fmt.Errorf("%w: %w", ErrInvalidConvention, err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return Convention{}, fmt.Errorf("%w: expected JSON object", ErrInvalidConvention)
	}

	const (
		fieldHandedness uint16 = 1 << iota
		fieldUp
		fieldForward
		fieldAssetFront
		fieldUnit
		fieldFrontFace
		fieldUvOrigin
		fieldNormalMapY
		fieldDepthRange
		fieldDepthDir
		fieldClipY
		fieldWireQuatOrder
		fieldExtrinsicsKind
		fieldMetersPerUnit
	)

	var (
		c    Convention
		seen uint16
	)

	for dec.More() {
		var keyTok json.Token
		keyTok, err = dec.Token()
		if err != nil {
			return Convention{}, fmt.Errorf("%w: %w", ErrInvalidConvention, err)
		}
		key, keyOK := keyTok.(string)
		if !keyOK {
			return Convention{}, fmt.Errorf("%w: expected object key string", ErrInvalidConvention)
		}

		var rawVal json.RawMessage
		if err = dec.Decode(&rawVal); err != nil {
			return Convention{}, fmt.Errorf("%w: %w", ErrInvalidConvention, err)
		}

		var (
			bit          uint16
			strTarget    *string
			isFloat      bool
			isExtrinsics bool
		)
		switch key {
		case "handedness":
			bit, strTarget = fieldHandedness, &c.Handedness
		case "up":
			bit, strTarget = fieldUp, &c.Up
		case "forward":
			bit, strTarget = fieldForward, &c.Forward
		case "asset_front":
			bit, strTarget = fieldAssetFront, &c.AssetFront
		case "unit":
			bit, strTarget = fieldUnit, &c.Unit
		case "front_face":
			bit, strTarget = fieldFrontFace, &c.FrontFace
		case "uv_origin":
			bit, strTarget = fieldUvOrigin, &c.UvOrigin
		case "normal_map_y":
			bit, strTarget = fieldNormalMapY, &c.NormalMapY
		case "depth_range":
			bit, strTarget = fieldDepthRange, &c.DepthRange
		case "depth_dir":
			bit, strTarget = fieldDepthDir, &c.DepthDir
		case "clip_y":
			bit, strTarget = fieldClipY, &c.ClipY
		case "wire_quat_order":
			bit, strTarget = fieldWireQuatOrder, &c.WireQuatOrder
		case "extrinsics_kind":
			bit, isExtrinsics = fieldExtrinsicsKind, true
		case "meters_per_unit":
			bit, isFloat = fieldMetersPerUnit, true
		default:
			return Convention{}, fmt.Errorf("%w: %q", ErrUnknownField, key)
		}

		if seen&bit != 0 {
			return Convention{}, fmt.Errorf("%w: duplicate field %q", ErrInvalidConvention, key)
		}
		seen |= bit

		trimmed := bytes.TrimSpace(rawVal)
		if bytes.Equal(trimmed, []byte("null")) {
			return Convention{}, fmt.Errorf("%w: field %q must not be null", ErrInvalidConvention, key)
		}

		if isFloat {
			var v float64
			if err = json.Unmarshal(trimmed, &v); err != nil {
				return Convention{}, fmt.Errorf("%w: field %q: %w", ErrInvalidConvention, key, err)
			}
			c.MetersPerUnit = v
			continue
		}

		var s string
		if err = json.Unmarshal(trimmed, &s); err != nil {
			return Convention{}, fmt.Errorf("%w: field %q: %w", ErrInvalidConvention, key, err)
		}
		if s == "" {
			return Convention{}, fmt.Errorf("%w: field %q must not be empty", ErrInvalidConvention, key)
		}
		if isExtrinsics {
			c.ExtrinsicsKind = ExtrinsicsKind(s)
		} else {
			*strTarget = s
		}
	}

	var endTok json.Token
	endTok, err = dec.Token()
	if err != nil {
		return Convention{}, fmt.Errorf("%w: %w", ErrInvalidConvention, err)
	}
	if endDelim, endOK := endTok.(json.Delim); !endOK || endDelim != '}' {
		return Convention{}, fmt.Errorf("%w: expected closing '}'", ErrInvalidConvention)
	}
	if _, err = dec.Token(); !errors.Is(err, io.EOF) {
		return Convention{}, fmt.Errorf("%w: unexpected trailing JSON data", ErrInvalidConvention)
	}

	if seen&fieldHandedness == 0 {
		return Convention{}, fmt.Errorf("%w: missing required field \"handedness\"", ErrInvalidConvention)
	}
	if seen&fieldUp == 0 {
		return Convention{}, fmt.Errorf("%w: missing required field \"up\"", ErrInvalidConvention)
	}
	if seen&fieldForward == 0 {
		return Convention{}, fmt.Errorf("%w: missing required field \"forward\"", ErrInvalidConvention)
	}

	if seen&fieldMetersPerUnit == 0 {
		c.MetersPerUnit = CanonicalMetersPerUnit
	}
	if c.Unit == "" && math.Abs(c.MetersPerUnit-1.0) <= 1e-12 {
		c.Unit = CanonicalUnit
	}
	if c.FrontFace == "" {
		if c.Handedness == HandednessLeft {
			c.FrontFace = FrontFaceCW
		} else {
			c.FrontFace = FrontFaceCCW
		}
	}
	if c.UvOrigin == "" {
		c.UvOrigin = CanonicalUvOrigin
	}
	if c.NormalMapY == "" {
		c.NormalMapY = CanonicalNormalMapY
	}
	if c.WireQuatOrder == "" {
		c.WireQuatOrder = CanonicalWireQuatOrder
	}
	if valErr := c.Validate(); valErr != nil {
		return Convention{}, valErr
	}
	return c, nil
}
