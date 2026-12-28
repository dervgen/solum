# `solum/hdr`

Pure-Go linear HDR frame codecs, display tone-mapping operators, O(1) exact pixel byte probes, dual-frame visual regression metrics (PSNR, 8x8 windowed SSIM, NVIDIA FLIP), byte-bounded LRU caching, and embeddable `net/http` endpoints (**0 external dependencies**, Go stdlib only, `CGO_ENABLED=0` compatible).

## Capabilities

- **Pure-Go Codecs (`Decode`, `DecodeEXR`, `DecodeEXRWithLimit`, `EncodeEXR`, `DecodePNG`, `DecodeAuto`)**: Supports raw interleaved `Uint8`/`Float16`/`Float32` buffers, standard 8/16-bit PNGs (linearized via sRGB EOTF), and single-part scanline OpenEXR v2 (`NO_COMPRESSION`, `ZIPS`, and `ZIP` 16-scanline blocks with predictor + even/odd byte interleave, capped by `DefaultMaxFrameBytes`).
- **Display Tone-Mapping (`RenderPNG`)**: Exposure EV (`2^EV`), `ACES` (Stephen Hill RRT+ODT fit), `AgX`, `Khronos PBR Neutral`, `Reinhard`, `Linear`, `False-Color EV`, `False-Color Oklab`, and channel isolation (`rgb`, `r`, `g`, `b`, `a`, `luma`).
- **O(1) Pixel Probing (`ProbePixel`, `ProbeRawPixel`, `ProbeRawPixelAt`)**: Reads `<= 16` bytes directly via `io.ReaderAt` to report exact linear float RGBA, Rec.709 luminance, EV stops, `NaN`/`Inf`/`OutOfSDR` flags, and display-mapped sRGB values.
- **Visual Regression & FLIP (`CompareFrames`, `CompareFramesInSpace`)**: Computes MSE, MAE, RMSE, MaxError, PSNR, 8x8 windowed SSIM, and pure-Go spatial + Hunt-adjusted YCxCz perceptual FLIP error maps.
- **Embeddable HTTP Handler (`NewHandler`)**: Ready-to-mount `GET /images/{id}/render`, `GET /images/{id}/probe`, `GET /images/{id}/stats`, and `GET /images/compare` backed by `FrameCache` (64 MiB default LRU budget) with pre-cache `Authorizer` / `ScopeResolver` tenant isolation (`scope + "\x00" + id`).
