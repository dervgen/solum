package hdr

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math"
	"slices"
	"strings"
)

const (
	exrMagic              uint32 = 0x01312f76
	exrVersion            uint32 = 2
	exrFlagTiled          uint32 = 0x00000200
	exrFlagDeep           uint32 = 0x00000800
	exrFlagMultiPart      uint32 = 0x00001000
	exrCompNone           uint8  = 0
	exrCompZIPS           uint8  = 2
	exrCompZIP            uint8  = 3
	exrPixelUint          int32  = 0
	exrPixelHalf          int32  = 1
	exrPixelFloat         int32  = 2
	maxEXRHeaderAttrBytes int32  = 1 << 20
)

var pngSignature = [8]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

type exrChannel struct {
	name      string
	pixelType int32
	xSampling int32
	ySampling int32
}

type exrHeader struct {
	channels    []exrChannel
	width       uint32
	height      uint32
	xMin        int32
	yMin        int32
	xMax        int32
	yMax        int32
	compression uint8
	hasWindow   bool
}

func decodeLEInt32(b []byte) int32 {
	var v int32
	if _, err := binary.Decode(b, binary.LittleEndian, &v); err != nil {
		return 0
	}
	return v
}

// ProbeRawPixelAt performs an O(1) bounded byte-range pixel read (<= 16 bytes) from r
// without loading or decoding the surrounding frame buffer.
func ProbeRawPixelAt(
	r io.ReaderAt,
	dataOffset int64,
	width, height, channels uint32,
	format PixelFormat,
	x, y uint32,
	opts RenderOptions,
) (PixelProbe, error) {
	if r == nil {
		return PixelProbe{}, errors.New("hdr: nil ReaderAt")
	}
	bpc := format.BytesPerComponent()
	if width == 0 || height == 0 || channels == 0 || channels > MaxImageChannels || bpc == 0 {
		return PixelProbe{}, fmt.Errorf("hdr: invalid image layout %dx%dx%d fmt=%d", width, height, channels, format)
	}
	if x >= width || y >= height {
		return PixelProbe{}, fmt.Errorf("hdr: probe coordinates (%d,%d) outside %dx%d", x, y, width, height)
	}
	if dataOffset < 0 {
		return PixelProbe{}, fmt.Errorf("hdr: negative dataOffset %d", dataOffset)
	}
	if uint64(width)*uint64(height) > MaxImagePixels {
		return PixelProbe{}, fmt.Errorf("hdr: pixel count exceeds %d limit", MaxImagePixels)
	}
	pixelBytes := int64(channels) * int64(bpc)
	pixelIndex := int64(y)*int64(width) + int64(x)
	rawOffset := pixelIndex * pixelBytes
	if rawOffset < 0 || dataOffset > math.MaxInt64-rawOffset {
		return PixelProbe{}, errors.New("hdr: pixel byte offset overflow")
	}
	byteOffset := dataOffset + rawOffset
	var buf [16]byte
	if _, err := r.ReadAt(buf[:pixelBytes], byteOffset); err != nil {
		return PixelProbe{}, fmt.Errorf("hdr: read pixel at offset %d: %w", byteOffset, err)
	}
	return ProbeRawPixel(buf[:pixelBytes], channels, format, x, y, opts)
}

// DecodeAuto inspects container magic bytes and decodes either an OpenEXR scanline file or a PNG image.
func DecodeAuto(data []byte) (*DecodedFrame, error) {
	if len(data) >= 4 && binary.LittleEndian.Uint32(data[:4]) == exrMagic {
		return DecodeEXR(bytes.NewReader(data))
	}
	if len(data) >= 8 && bytes.Equal(data[:8], pngSignature[:]) {
		return DecodePNG(bytes.NewReader(data))
	}
	return nil, errors.New("hdr: unrecognized image container (expected OpenEXR or PNG)")
}

// DecodePNG decodes an 8-bit or 16-bit PNG stream into a linear float32 RGBA DecodedFrame.
// Bounds input size to DefaultMaxFrameBytes and validates pixel dimensions via png.DecodeConfig
// before allocating pixel buffers.
func DecodePNG(r io.Reader) (*DecodedFrame, error) {
	raw, err := io.ReadAll(io.LimitReader(r, DefaultMaxFrameBytes+1))
	if err != nil {
		return nil, fmt.Errorf("hdr: read png stream: %w", err)
	}
	if int64(len(raw)) > DefaultMaxFrameBytes {
		return nil, fmt.Errorf("hdr: png stream exceeds %d byte limit", DefaultMaxFrameBytes)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("hdr: decode png config: %w", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > math.MaxInt32 || cfg.Height > math.MaxInt32 {
		return nil, errors.New("hdr: empty or oversized png bounds")
	}
	if uint64(cfg.Width)*uint64(cfg.Height) > MaxImagePixels {
		return nil, fmt.Errorf("hdr: png pixel count %d exceeds limit", uint64(cfg.Width)*uint64(cfg.Height))
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("hdr: decode png: %w", err)
	}
	b := img.Bounds()
	dx := b.Dx()
	dy := b.Dy()
	if dx <= 0 || dy <= 0 || dx > math.MaxInt32 || dy > math.MaxInt32 {
		return nil, errors.New("hdr: empty or oversized png bounds")
	}
	w := uint32(dx)
	h := uint32(dy)
	pixelCount := uint64(w) * uint64(h)
	if pixelCount > MaxImagePixels {
		return nil, fmt.Errorf("hdr: png pixel count %d exceeds limit", pixelCount)
	}

	rgba := make([]float32, pixelCount*4)
	idx := 0
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			c64, ok := color.NRGBA64Model.Convert(img.At(x, y)).(color.NRGBA64)
			if !ok {
				return nil, errors.New("hdr: unexpected color conversion")
			}
			rgba[idx] = float32(srgbToLinear(float64(c64.R) / 65535.0))
			rgba[idx+1] = float32(srgbToLinear(float64(c64.G) / 65535.0))
			rgba[idx+2] = float32(srgbToLinear(float64(c64.B) / 65535.0))
			rgba[idx+3] = float32(float64(c64.A) / 65535.0)
			idx += 4
		}
	}
	channels := detectPNGChannels(img)
	return finalizeDecodedFrame(rgba, w, h, channels, PixelUint8), nil
}

func detectPNGChannels(img image.Image) uint32 {
	switch img.(type) {
	case *image.Gray, *image.Gray16:
		return 1
	default:
		return 4
	}
}

// DecodeEXR decodes a single-part scanline OpenEXR v2 stream (NO_COMPRESSION, ZIPS, or ZIP)
// with HALF, FLOAT, or UINT channels in pure Go (zero CGO), capped at DefaultMaxFrameBytes.
func DecodeEXR(r io.Reader) (*DecodedFrame, error) {
	return DecodeEXRWithLimit(r, DefaultMaxFrameBytes)
}

// DecodeEXRWithLimit decodes a single-part scanline OpenEXR v2 stream with an explicit byte ceiling.
func DecodeEXRWithLimit(r io.Reader, maxBytes int64) (*DecodedFrame, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFrameBytes
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("hdr: read exr stream: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("hdr: OpenEXR stream exceeds %d byte limit", maxBytes)
	}
	hdr, pos, err := parseEXRHeader(data)
	if err != nil {
		return nil, err
	}
	var linesPerBlock int
	switch hdr.compression {
	case exrCompNone, exrCompZIPS:
		linesPerBlock = 1
	case exrCompZIP:
		linesPerBlock = 16
	default:
		return nil, fmt.Errorf("hdr: unsupported OpenEXR compression %d (supported: NONE=0, ZIPS=2, ZIP=3)", hdr.compression)
	}

	heightInt := int(hdr.height)
	numBlocks := (heightInt + linesPerBlock - 1) / linesPerBlock
	if numBlocks <= 0 || pos < 0 {
		return nil, errors.New("hdr: invalid OpenEXR line offset table geometry")
	}
	offsetTableBytes := uint64(numBlocks) * 8 // #nosec G115 -- numBlocks > 0 checked above
	dataLen := uint64(len(data))
	pos64 := uint64(pos) // #nosec G115 -- pos >= 0 checked above
	if pos64 > dataLen || offsetTableBytes > dataLen-pos64 {
		return nil, errors.New("hdr: truncated OpenEXR line offset table")
	}
	offsets := make([]uint64, numBlocks)
	for i := range numBlocks {
		offsets[i] = binary.LittleEndian.Uint64(data[pos+i*8 : pos+(i+1)*8])
	}

	const maxEXRChannels = 64
	if len(hdr.channels) > maxEXRChannels {
		return nil, fmt.Errorf("hdr: OpenEXR channel count %d exceeds limit %d", len(hdr.channels), maxEXRChannels)
	}
	bytesPerPixelLine := 0
	for _, ch := range hdr.channels {
		bytesPerPixelLine += exrPixelTypeBytes(ch.pixelType)
	}
	if bytesPerPixelLine <= 0 {
		return nil, errors.New("hdr: OpenEXR header contains no channels")
	}

	// Pre-validate all block offsets, packed sizes, non-overlapping byte spans and scanlines,
	// and cumulative decompressed bytes BEFORE allocating the output RGBA buffer to prevent
	// OOM and duplicate/overlapping-block decompression amplification bombs.
	type exrBlockSpec struct {
		off64        uint64
		packedSize   uint64
		startLine    int
		blockLines   int
		rawBlockSize int
	}
	blockSpecs := make([]exrBlockSpec, numBlocks)
	coveredLines := make([]bool, heightInt)
	type byteSpan struct {
		start uint64
		end   uint64
	}
	spans := make([]byteSpan, numBlocks)
	maxTotalDecompressed := uint64(DefaultMaxFrameBytes) * 2
	if maxBytes > 0 {
		callerCap := uint64(maxBytes)
		if callerCap <= math.MaxUint64/2 {
			callerCap *= 2
		} else {
			callerCap = math.MaxUint64
		}
		if callerCap < maxTotalDecompressed {
			maxTotalDecompressed = callerCap
		}
	}
	var totalDecompressed uint64
	for blockIdx, off64 := range offsets {
		if off64 > dataLen || dataLen-off64 < 8 {
			return nil, fmt.Errorf("hdr: OpenEXR block %d offset %d out of bounds", blockIdx, off64)
		}
		yCoord := decodeLEInt32(data[off64 : off64+4])
		packedSize32 := decodeLEInt32(data[off64+4 : off64+8])
		if packedSize32 < 0 || uint64(packedSize32) > dataLen-(off64+8) {
			return nil, fmt.Errorf("hdr: OpenEXR block %d invalid packed size %d", blockIdx, packedSize32)
		}
		spanEnd := off64 + 8 + uint64(packedSize32)
		spans[blockIdx] = byteSpan{start: off64, end: spanEnd}
		startLine := int(yCoord) - int(hdr.yMin)
		if startLine < 0 || startLine >= heightInt {
			return nil, fmt.Errorf("hdr: OpenEXR block %d y=%d outside dataWindow", blockIdx, yCoord)
		}
		blockLines := linesPerBlock
		if startLine+blockLines > heightInt {
			blockLines = heightInt - startLine
		}
		if blockLines <= 0 || bytesPerPixelLine <= 0 {
			return nil, fmt.Errorf("hdr: OpenEXR block %d invalid dimensions", blockIdx)
		}
		for y := startLine; y < startLine+blockLines; y++ {
			if coveredLines[y] {
				return nil, fmt.Errorf("hdr: OpenEXR overlapping scanline %d at block %d", y, blockIdx)
			}
			coveredLines[y] = true
		}
		rawBlockSize64 := uint64(blockLines) * uint64(hdr.width) * uint64(bytesPerPixelLine)
		if rawBlockSize64 > uint64(DefaultMaxFrameBytes) || rawBlockSize64 > maxTotalDecompressed {
			return nil, fmt.Errorf("hdr: OpenEXR block %d uncompressed size %d exceeds limit", blockIdx, rawBlockSize64)
		}
		if totalDecompressed > maxTotalDecompressed-rawBlockSize64 {
			return nil, fmt.Errorf("hdr: OpenEXR cumulative uncompressed size exceeds limit %d", maxTotalDecompressed)
		}
		totalDecompressed += rawBlockSize64
		blockSpecs[blockIdx] = exrBlockSpec{
			off64:        off64,
			packedSize:   uint64(packedSize32),
			startLine:    startLine,
			blockLines:   blockLines,
			rawBlockSize: int(rawBlockSize64),
		}
	}
	slices.SortFunc(spans, func(a, b byteSpan) int {
		if a.start < b.start {
			return -1
		}
		if a.start > b.start {
			return 1
		}
		if a.end < b.end {
			return -1
		}
		if a.end > b.end {
			return 1
		}
		return 0
	})
	for i := 1; i < len(spans); i++ {
		if spans[i].start < spans[i-1].end {
			return nil, fmt.Errorf("hdr: OpenEXR overlapping block byte spans [%d,%d) and [%d,%d)", spans[i-1].start, spans[i-1].end, spans[i].start, spans[i].end)
		}
	}

	pixelCount := uint64(hdr.width) * uint64(hdr.height)
	rgba := make([]float32, pixelCount*4)
	for px := uint64(0); px < pixelCount; px++ {
		rgba[px*4+3] = 1.0
	}

	srcFmt := PixelFloat16
	for _, ch := range hdr.channels {
		if ch.pixelType == exrPixelFloat {
			srcFmt = PixelFloat32
			break
		}
	}

	for _, spec := range blockSpecs {
		packedEnd := spec.off64 + 8 + spec.packedSize
		packed := data[spec.off64+8 : packedEnd]

		var rawBlock []byte
		if hdr.compression == exrCompNone || spec.packedSize == uint64(spec.rawBlockSize) { // #nosec G115 -- rawBlockSize > 0 validated above
			if len(packed) != spec.rawBlockSize {
				return nil, fmt.Errorf("hdr: OpenEXR uncompressed block size %d != %d", len(packed), spec.rawBlockSize)
			}
			rawBlock = packed
		} else {
			rawBlock, err = decompressEXRZipBlock(packed, spec.rawBlockSize)
			if err != nil {
				return nil, err
			}
		}

		unpackEXRScanlineBlock(rgba, rawBlock, hdr, spec.startLine, spec.blockLines)
	}

	chCount := MaxImageChannels
	if nCh := len(hdr.channels); nCh > 0 && nCh < int(MaxImageChannels) {
		chCount = uint32(nCh)
	}
	return finalizeDecodedFrame(rgba, hdr.width, hdr.height, chCount, srcFmt), nil
}

// EncodeEXR writes a DecodedFrame as a standard single-part scanline FLOAT32 OpenEXR v2 stream
// (using ZIP 16-scanline compression when compress is true, or NO_COMPRESSION otherwise).
func EncodeEXR(w io.Writer, frame *DecodedFrame, compress bool) error {
	if frame == nil || frame.Width == 0 || frame.Height == 0 {
		return errors.New("hdr: cannot encode empty frame to OpenEXR")
	}
	pixelCount := uint64(frame.Width) * uint64(frame.Height)
	if uint64(len(frame.RGBA)) < pixelCount*4 {
		return errors.New("hdr: DecodedFrame RGBA buffer shorter than dimensions")
	}

	comp := exrCompNone
	linesPerBlock := 1
	if compress {
		comp = exrCompZIP
		linesPerBlock = 16
	}

	var hdrBuf bytes.Buffer
	var scratch [8]byte
	binary.LittleEndian.PutUint32(scratch[0:4], exrMagic)
	binary.LittleEndian.PutUint32(scratch[4:8], exrVersion)
	hdrBuf.Write(scratch[:8])

	// channels attribute (alphabetical: A, B, G, R in FLOAT32)
	writeEXRAttrHeader(&hdrBuf, "channels", "chlist", 4*(2+16)+1)
	for _, chName := range []string{"A", "B", "G", "R"} {
		hdrBuf.WriteString(chName)
		hdrBuf.WriteByte(0)
		var chEntry [16]byte
		binary.LittleEndian.PutUint32(chEntry[0:4], uint32(exrPixelFloat))
		binary.LittleEndian.PutUint32(chEntry[8:12], 1)
		binary.LittleEndian.PutUint32(chEntry[12:16], 1)
		hdrBuf.Write(chEntry[:])
	}
	hdrBuf.WriteByte(0) // end of chlist

	// compression attribute
	writeEXRAttrHeader(&hdrBuf, "compression", "compression", 1)
	hdrBuf.WriteByte(comp)

	// dataWindow and displayWindow attributes
	var box [16]byte
	binary.LittleEndian.PutUint32(box[0:4], 0)
	binary.LittleEndian.PutUint32(box[4:8], 0)
	binary.LittleEndian.PutUint32(box[8:12], frame.Width-1)
	binary.LittleEndian.PutUint32(box[12:16], frame.Height-1)
	writeEXRAttrHeader(&hdrBuf, "dataWindow", "box2i", 16)
	hdrBuf.Write(box[:])
	writeEXRAttrHeader(&hdrBuf, "displayWindow", "box2i", 16)
	hdrBuf.Write(box[:])

	// lineOrder (INCREASING_Y = 0)
	writeEXRAttrHeader(&hdrBuf, "lineOrder", "lineOrder", 1)
	hdrBuf.WriteByte(0)

	// pixelAspectRatio (1.0f)
	var aspect [4]byte
	binary.LittleEndian.PutUint32(aspect[:], math.Float32bits(1.0))
	writeEXRAttrHeader(&hdrBuf, "pixelAspectRatio", "float", 4)
	hdrBuf.Write(aspect[:])

	hdrBuf.WriteByte(0) // end of header attributes

	width := int(frame.Width)
	height := int(frame.Height)
	numBlocks := (height + linesPerBlock - 1) / linesPerBlock
	chunks := make([][]byte, numBlocks)

	for bIdx := range numBlocks {
		startY := bIdx * linesPerBlock
		blockLines := linesPerBlock
		if startY+blockLines > height {
			blockLines = height - startY
		}
		raw := make([]byte, blockLines*width*16)
		off := 0
		for ly := range blockLines {
			y := startY + ly
			rowBase := y * width * 4
			// Planar alphabetical order per scanline: A (3), B (2), G (1), R (0)
			for _, rgbaComp := range []int{3, 2, 1, 0} {
				for x := range width {
					bits := math.Float32bits(frame.RGBA[rowBase+x*4+rgbaComp])
					binary.LittleEndian.PutUint32(raw[off:off+4], bits)
					off += 4
				}
			}
		}

		payload := raw
		if compress {
			compressed, err := compressEXRZipBlock(raw)
			if err != nil {
				return err
			}
			if len(compressed) < len(raw) {
				payload = compressed
			}
		}

		payloadLen := len(payload)
		if startY < 0 || startY > math.MaxInt32 || payloadLen < 0 || payloadLen > math.MaxInt32 {
			return errors.New("hdr: OpenEXR chunk size overflow")
		}
		chunk := make([]byte, 8+payloadLen)
		binary.LittleEndian.PutUint32(chunk[0:4], uint32(startY))
		binary.LittleEndian.PutUint32(chunk[4:8], uint32(payloadLen))
		copy(chunk[8:], payload)
		chunks[bIdx] = chunk
	}

	if _, err := w.Write(hdrBuf.Bytes()); err != nil {
		return err
	}
	headerAndOffsets := hdrBuf.Len() + numBlocks*8
	if headerAndOffsets < 0 {
		return errors.New("hdr: invalid OpenEXR header size")
	}
	curOffset := uint64(headerAndOffsets)
	for _, chunk := range chunks {
		binary.LittleEndian.PutUint64(scratch[:], curOffset)
		if _, err := w.Write(scratch[:]); err != nil {
			return err
		}
		curOffset += uint64(len(chunk))
	}
	for _, chunk := range chunks {
		if _, err := w.Write(chunk); err != nil {
			return err
		}
	}
	return nil
}

func writeEXRAttrHeader(buf *bytes.Buffer, name, attrType string, size uint32) {
	buf.WriteString(name)
	buf.WriteByte(0)
	buf.WriteString(attrType)
	buf.WriteByte(0)
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], size)
	buf.Write(sz[:])
}

func parseEXRHeader(data []byte) (exrHeader, int, error) {
	var hdr exrHeader
	if len(data) < 9 {
		return hdr, 0, errors.New("hdr: OpenEXR stream too short")
	}
	if binary.LittleEndian.Uint32(data[0:4]) != exrMagic {
		return hdr, 0, errors.New("hdr: invalid OpenEXR magic")
	}
	verFlags := binary.LittleEndian.Uint32(data[4:8])
	if (verFlags & 0xff) != exrVersion {
		return hdr, 0, fmt.Errorf("hdr: unsupported OpenEXR version %d", verFlags&0xff)
	}
	if (verFlags & (exrFlagTiled | exrFlagDeep | exrFlagMultiPart)) != 0 {
		return hdr, 0, errors.New("hdr: tiled, deep, or multi-part OpenEXR not supported by pure-Go scanline decoder (expected single-part scanline NONE/ZIPS/ZIP)")
	}

	pos := 8
	for {
		if pos >= len(data) {
			return hdr, 0, errors.New("hdr: truncated OpenEXR header")
		}
		if data[pos] == 0 {
			pos++
			break
		}
		attrName, nextPos, err := readNullTermString(data, pos, 256)
		if err != nil {
			return hdr, 0, err
		}
		attrType, nextPos, err := readNullTermString(data, nextPos, 256)
		if err != nil {
			return hdr, 0, err
		}
		if nextPos+4 > len(data) {
			return hdr, 0, errors.New("hdr: truncated OpenEXR attribute size")
		}
		attrSize := decodeLEInt32(data[nextPos : nextPos+4])
		nextPos += 4
		if attrSize < 0 || attrSize > maxEXRHeaderAttrBytes || nextPos+int(attrSize) > len(data) {
			return hdr, 0, fmt.Errorf("hdr: invalid OpenEXR attribute %q size %d", attrName, attrSize)
		}
		val := data[nextPos : nextPos+int(attrSize)]
		pos = nextPos + int(attrSize)

		switch attrName {
		case "channels":
			if attrType != "chlist" {
				return hdr, 0, errors.New("hdr: invalid OpenEXR channels attribute type")
			}
			chs, err := parseEXRChannelList(val)
			if err != nil {
				return hdr, 0, err
			}
			hdr.channels = chs
		case "compression":
			if len(val) != 1 {
				return hdr, 0, errors.New("hdr: invalid OpenEXR compression attribute")
			}
			hdr.compression = val[0]
		case "dataWindow":
			if len(val) != 16 {
				return hdr, 0, errors.New("hdr: invalid OpenEXR dataWindow attribute")
			}
			hdr.xMin = decodeLEInt32(val[0:4])
			hdr.yMin = decodeLEInt32(val[4:8])
			hdr.xMax = decodeLEInt32(val[8:12])
			hdr.yMax = decodeLEInt32(val[12:16])
			hdr.hasWindow = true
		}
	}

	if !hdr.hasWindow || hdr.xMax < hdr.xMin || hdr.yMax < hdr.yMin {
		return hdr, 0, errors.New("hdr: invalid or missing OpenEXR dataWindow")
	}
	w64 := int64(hdr.xMax) - int64(hdr.xMin) + 1
	h64 := int64(hdr.yMax) - int64(hdr.yMin) + 1
	if w64 <= 0 || h64 <= 0 || w64 > math.MaxInt32 || h64 > math.MaxInt32 || uint64(w64)*uint64(h64) > MaxImagePixels {
		return hdr, 0, fmt.Errorf("hdr: OpenEXR dimensions %dx%d exceed limit", w64, h64)
	}
	hdr.width = uint32(w64)
	hdr.height = uint32(h64)
	return hdr, pos, nil
}

func parseEXRChannelList(val []byte) ([]exrChannel, error) {
	var out []exrChannel
	pos := 0
	for pos < len(val) {
		if val[pos] == 0 {
			return out, nil
		}
		name, nextPos, err := readNullTermString(val, pos, 255)
		if err != nil {
			return nil, err
		}
		if nextPos+16 > len(val) {
			return nil, errors.New("hdr: truncated OpenEXR channel entry")
		}
		pType := decodeLEInt32(val[nextPos : nextPos+4])
		if exrPixelTypeBytes(pType) == 0 {
			return nil, fmt.Errorf("hdr: unsupported OpenEXR pixelType %d", pType)
		}
		xSamp := decodeLEInt32(val[nextPos+8 : nextPos+12])
		ySamp := decodeLEInt32(val[nextPos+12 : nextPos+16])
		if xSamp != 1 || ySamp != 1 {
			return nil, errors.New("hdr: subsampled OpenEXR channels not supported")
		}
		out = append(out, exrChannel{
			name:      name,
			pixelType: pType,
			xSampling: xSamp,
			ySampling: ySamp,
		})
		pos = nextPos + 16
	}
	return nil, errors.New("hdr: unterminated OpenEXR chlist")
}

func readNullTermString(buf []byte, start, maxLen int) (string, int, error) {
	limit := len(buf)
	if start+maxLen+1 < limit {
		limit = start + maxLen + 1
	}
	for i := start; i < limit; i++ {
		if buf[i] == 0 {
			return string(buf[start:i]), i + 1, nil
		}
	}
	return "", 0, errors.New("hdr: unterminated OpenEXR string")
}

func exrPixelTypeBytes(pixelType int32) int {
	switch pixelType {
	case exrPixelHalf:
		return 2
	case exrPixelUint, exrPixelFloat:
		return 4
	default:
		return 0
	}
}

func compressEXRZipBlock(raw []byte) ([]byte, error) {
	n := len(raw)
	interleaved := make([]byte, n)
	half := (n + 1) / 2
	for i := range n {
		if i%2 == 0 {
			interleaved[i/2] = raw[i]
		} else {
			interleaved[half+i/2] = raw[i]
		}
	}
	predicted := make([]byte, n)
	if n > 0 {
		predicted[0] = interleaved[0]
		for i := 1; i < n; i++ {
			predicted[i] = interleaved[i] - interleaved[i-1] + 128
		}
	}
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	if _, err := zw.Write(predicted); err != nil {
		var closer io.Closer = zw
		closer.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func decompressEXRZipBlock(packed []byte, expectedSize int) ([]byte, error) {
	zr, err := zlib.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, fmt.Errorf("hdr: OpenEXR zlib header: %w", err)
	}
	defer zr.Close()

	tmp, err := io.ReadAll(io.LimitReader(zr, int64(expectedSize)+1))
	if err != nil {
		return nil, fmt.Errorf("hdr: OpenEXR zlib read: %w", err)
	}
	if len(tmp) != expectedSize {
		return nil, fmt.Errorf("hdr: OpenEXR decompressed block size %d != %d", len(tmp), expectedSize)
	}
	for i := 1; i < len(tmp); i++ {
		tmp[i] = tmp[i] + tmp[i-1] - 128
	}
	out := make([]byte, expectedSize)
	half := (expectedSize + 1) / 2
	for i := range expectedSize {
		if i%2 == 0 {
			out[i] = tmp[i/2]
		} else {
			out[i] = tmp[half+i/2]
		}
	}
	return out, nil
}

func unpackEXRScanlineBlock(rgba []float32, rawBlock []byte, hdr exrHeader, startLine, blockLines int) {
	off := 0
	widthInt := int(hdr.width)
	isSingleLuma := len(hdr.channels) == 1 && strings.EqualFold(hdr.channels[0].name, "Y")
	for ly := range blockLines {
		y := startLine + ly
		rowBase := y * widthInt * 4
		for _, ch := range hdr.channels {
			targetSlot := mapEXRChannelSlot(ch.name)
			stepBytes := exrPixelTypeBytes(ch.pixelType)
			for x := range widthInt {
				val := decodeEXRSample(ch.pixelType, rawBlock[off:off+stepBytes])
				off += stepBytes
				if isSingleLuma {
					rgba[rowBase+x*4] = val
					rgba[rowBase+x*4+1] = val
					rgba[rowBase+x*4+2] = val
				} else if targetSlot >= 0 {
					rgba[rowBase+x*4+targetSlot] = val
				}
			}
		}
	}
}

func mapEXRChannelSlot(name string) int {
	short := name
	if dot := strings.LastIndexByte(name, '.'); dot >= 0 {
		short = name[dot+1:]
	}
	switch strings.ToUpper(short) {
	case "R", "Y":
		return 0
	case "G":
		return 1
	case "B":
		return 2
	case "A":
		return 3
	default:
		return -1
	}
}

func decodeEXRSample(pixelType int32, b []byte) float32 {
	switch pixelType {
	case exrPixelHalf:
		return float16ToFloat32(binary.LittleEndian.Uint16(b))
	case exrPixelFloat:
		return math.Float32frombits(binary.LittleEndian.Uint32(b))
	case exrPixelUint:
		return float32(binary.LittleEndian.Uint32(b))
	default:
		return 0
	}
}

func finalizeDecodedFrame(rgba []float32, width, height, channels uint32, srcFmt PixelFormat) *DecodedFrame {
	minLuma := math.MaxFloat64
	maxLuma := -math.MaxFloat64
	var sumLuma float64
	var finitePixels, nanCount, infCount uint64

	pixelCount := uint64(width) * uint64(height)
	for px := uint64(0); px < pixelCount; px++ {
		off := px * 4
		pxNonFinite := false
		for c := uint64(0); c < 4; c++ {
			v := float64(rgba[off+c])
			if math.IsNaN(v) {
				nanCount++
				pxNonFinite = true
			} else if math.IsInf(v, 0) {
				infCount++
				pxNonFinite = true
			}
		}
		if !pxNonFinite {
			luma := 0.2126*float64(rgba[off]) + 0.7152*float64(rgba[off+1]) + 0.0722*float64(rgba[off+2])
			if luma < minLuma {
				minLuma = luma
			}
			if luma > maxLuma {
				maxLuma = luma
			}
			sumLuma += luma
			finitePixels++
		}
	}
	if finitePixels == 0 {
		minLuma = 0
		maxLuma = 0
	}

	return &DecodedFrame{
		RGBA:         rgba,
		Width:        width,
		Height:       height,
		Channels:     channels,
		SourceFormat: srcFmt,
		Stats: FrameStats{
			Width:    width,
			Height:   height,
			Channels: channels,
			MinLuma:  minLuma,
			MaxLuma:  maxLuma,
			MeanLuma: sumLuma / math.Max(float64(finitePixels), 1.0),
			NaNCount: nanCount,
			InfCount: infCount,
		},
	}
}
