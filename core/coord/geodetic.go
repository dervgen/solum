package coord

import "math"

// WGS84 reference ellipsoid constants (SSOT: coordinate_system_contract.v2.json A9).
const (
	// WGS84SemiMajorAxisM is the WGS84 equatorial semi-major axis in meters.
	WGS84SemiMajorAxisM = 6378137.0
	// WGS84InverseFlattening is the WGS84 inverse flattening factor (1/f).
	WGS84InverseFlattening = 298.257223563
	// WGS84PolarSingularityLatDeg is the latitude threshold (degrees) above which
	// EcefToEnuCanonical switches to a singularity-free polar tangent basis.
	WGS84PolarSingularityLatDeg = 89.9

	wgs84Flattening     = 1.0 / WGS84InverseFlattening
	wgs84EccentricitySq = wgs84Flattening * (2.0 - wgs84Flattening)
	wgs84OneMinusE2     = 1.0 - wgs84EccentricitySq
)

// Wgs84LlaToEcef converts WGS84 geodetic coordinates (latitude in degrees,
// longitude in degrees, ellipsoidal altitude in meters) into double-precision
// Earth-Centered Earth-Fixed (ECEF) Cartesian coordinates in meters (A9).
// Returns the zero Vec3 on any non-finite input.
func Wgs84LlaToEcef(latDeg, lonDeg, altM float64) Vec3 {
	if !isFiniteFloat(latDeg) || !isFiniteFloat(lonDeg) || !isFiniteFloat(altM) {
		return Vec3{}
	}
	sinLat, cosLat := math.Sincos(DegToRad(latDeg))
	sinLon, cosLon := math.Sincos(DegToRad(lonDeg))
	denom := math.Sqrt(1.0 - wgs84EccentricitySq*sinLat*sinLat)
	primeVertical := WGS84SemiMajorAxisM / denom
	rXY := (primeVertical + altM) * cosLat
	return Vec3{
		X: rXY * cosLon,
		Y: rXY * sinLon,
		Z: (primeVertical*wgs84OneMinusE2 + altM) * sinLat,
	}
}

// EcefToEnuCanonical transforms targetEcef relative to originEcef in float64
// precision and projects the relative vector into DervGen Canonical space
// (East=+X, Up=+Y, North=-Z, i.e. (E, N, U) -> (E, U, -N), det=+1) anchored
// at (originLatDeg, originLonDeg) (A9 / INV-11).
//
// For |originLatDeg| > 89.9 degrees, a well-conditioned polar tangent basis
// with det=+1 anchored to the prime meridian is used to avoid azimuthal
// singularity and prevent NaN/Inf. Returns zero Vec3 on any non-finite input.
func EcefToEnuCanonical(targetEcef, originEcef Vec3, originLatDeg, originLonDeg float64) Vec3 {
	if !isFiniteVec3(targetEcef) || !isFiniteVec3(originEcef) ||
		!isFiniteFloat(originLatDeg) || !isFiniteFloat(originLonDeg) {
		return Vec3{}
	}
	// Perform relative subtraction in full float64 precision before rotation (INV-11).
	d := Vec3{
		X: targetEcef.X - originEcef.X,
		Y: targetEcef.Y - originEcef.Y,
		Z: targetEcef.Z - originEcef.Z,
	}
	sinLat, cosLat := math.Sincos(DegToRad(originLatDeg))
	sinLon, cosLon := math.Sincos(DegToRad(originLonDeg))

	if math.Abs(originLatDeg) > WGS84PolarSingularityLatDeg {
		// Prime-meridian-anchored Gram-Schmidt polar tangent basis (det=+1)
		// aligned with aether::render_space_frame::ecef_to_enu_canonical and
		// @dervgen/tecton-math ecefToEnuCanonical (A9 / INV-11):
		//   up    = (cosLat*cosLon, cosLat*sinLon, sinLat)
		//   ref   = (0, 1, 0) if |up.Y| < 0.9 else (1, 0, 0)
		//   east  = normalize(ref - dot(ref, up) * up)
		//   north = cross(up, east)
		upAxis := Vec3{
			X: cosLat * cosLon,
			Y: cosLat * sinLon,
			Z: sinLat,
		}
		refEast := Vec3{X: 0, Y: 1, Z: 0}
		if math.Abs(upAxis.Y) >= 0.9 {
			refEast = Vec3{X: 1, Y: 0, Z: 0}
		}
		proj := Dot(refEast, upAxis)
		eastAxis := Normalize(Vec3{
			X: refEast.X - proj*upAxis.X,
			Y: refEast.Y - proj*upAxis.Y,
			Z: refEast.Z - proj*upAxis.Z,
		})
		northAxis := Cross(upAxis, eastAxis)
		return Vec3{
			X: Dot(d, eastAxis),
			Y: Dot(d, upAxis),
			Z: -Dot(d, northAxis),
		}
	}

	east := -sinLon*d.X + cosLon*d.Y
	north := -sinLat*cosLon*d.X - sinLat*sinLon*d.Y + cosLat*d.Z
	up := cosLat*cosLon*d.X + cosLat*sinLon*d.Y + sinLat*d.Z
	return Vec3{X: east, Y: up, Z: -north}
}

// Wgs84ToCanonicalEnu converts a WGS84 (latDeg, lonDeg, altM) position into
// DervGen Canonical coordinates (East=+X, Up=+Y, North=-Z) relative to the
// geodetic anchor (originLatDeg, originLonDeg, originAltM) using float64 ECEF
// relative subtraction (A9 / INV-11).
func Wgs84ToCanonicalEnu(latDeg, lonDeg, altM, originLatDeg, originLonDeg, originAltM float64) Vec3 {
	if !isFiniteFloat(latDeg) || !isFiniteFloat(lonDeg) || !isFiniteFloat(altM) ||
		!isFiniteFloat(originLatDeg) || !isFiniteFloat(originLonDeg) || !isFiniteFloat(originAltM) {
		return Vec3{}
	}
	targetEcef := Wgs84LlaToEcef(latDeg, lonDeg, altM)
	originEcef := Wgs84LlaToEcef(originLatDeg, originLonDeg, originAltM)
	return EcefToEnuCanonical(targetEcef, originEcef, originLatDeg, originLonDeg)
}

// NedToCanonical maps a North-East-Down vector {X: N, Y: E, Z: D} into DervGen
// Canonical coordinates (East=+X, Up=+Y, North=-Z): (N, E, D) -> (E, -D, -N) (det=+1, A9).
func NedToCanonical(ned Vec3) Vec3 {
	return Vec3{X: ned.Y, Y: -ned.Z, Z: -ned.X}
}
