// Reads the size of a JPEG from its header, before anything decodes it.

export const MAX_JPEG_BYTES = 262_144;
export const MAX_FRAME_PIXELS = 16_777_216;

export function readJpegSize(
  jpeg: Uint8Array,
  largestSide: number,
): { readonly width: number; readonly height: number } | null {
  const len = jpeg.byteLength;
  if (len < 4 || len > MAX_JPEG_BYTES) {
    return null;
  }
  if (jpeg[0] !== 0xff || jpeg[1] !== 0xd8 || jpeg[2] !== 0xff) {
    return null;
  }
  let i = 2;
  while (i < len) {
    if (jpeg[i] !== 0xff) {
      return null;
    }
    while (i < len && jpeg[i] === 0xff) {
      i++;
    }
    const marker = jpeg[i];
    if (marker === undefined) {
      return null;
    }
    i++;
    if (marker === 0xd9 || marker === 0xda) {
      return null;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
      continue;
    }
    const lenHi = jpeg[i];
    const lenLo = jpeg[i + 1];
    if (lenHi === undefined || lenLo === undefined) {
      return null;
    }
    const segLen = (lenHi << 8) | lenLo;
    if (segLen < 2 || i + segLen > len) {
      return null;
    }
    const isSof =
      marker >= 0xc0 &&
      marker <= 0xcf &&
      marker !== 0xc4 &&
      marker !== 0xc8 &&
      marker !== 0xcc;
    if (isSof) {
      if (segLen < 7) {
        return null;
      }
      const hHi = jpeg[i + 3];
      const hLo = jpeg[i + 4];
      const wHi = jpeg[i + 5];
      const wLo = jpeg[i + 6];
      if (
        hHi === undefined ||
        hLo === undefined ||
        wHi === undefined ||
        wLo === undefined
      ) {
        return null;
      }
      const height = (hHi << 8) | hLo;
      const width = (wHi << 8) | wLo;
      if (
        width < 1 ||
        height < 1 ||
        width > largestSide ||
        height > largestSide ||
        width * height > MAX_FRAME_PIXELS
      ) {
        return null;
      }
      return { width, height };
    }
    i += segLen;
  }
  return null;
}
