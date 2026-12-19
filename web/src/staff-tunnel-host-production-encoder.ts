import { MAX_HOST_JPEG_BYTES } from './staff-tunnel-host-core-protocol';

const JPEG_ATTEMPTS = [
  { scale: 1, quality: 0.72 },
  { scale: 1, quality: 0.50 },
  { scale: 0.8, quality: 0.50 },
  // Keep more text pixels before falling back to half resolution or less.
  { scale: 0.75, quality: 0.32 },
  { scale: 0.6, quality: 0.28 },
  { scale: 0.5, quality: 0.31 },
  { scale: 0.4, quality: 0.35 },
  { scale: 0.375, quality: 0.30 },
  { scale: 0.25, quality: 0.30 },
] as const;

export async function encodeHostFrame(
  pixels: Uint8ClampedArray<ArrayBuffer>,
  width: number,
  height: number,
  current: () => boolean,
  budgetBytes = MAX_HOST_JPEG_BYTES,
): Promise<Uint8Array | null> {
  if (!current()) return null;
  const limit = Math.min(MAX_HOST_JPEG_BYTES, budgetBytes);
  const source = document.createElement('canvas');
  const resized = document.createElement('canvas');
  try {
    source.width = width;
    source.height = height;
    const sourceContext = source.getContext('2d', { alpha: false });
    const resizedContext = resized.getContext('2d', { alpha: false });
    if (!sourceContext || !resizedContext) return null;
    sourceContext.putImageData(new ImageData(pixels, width, height), 0, 0);

    for (const { scale, quality } of JPEG_ATTEMPTS) {
      if (!current()) return null;
      let target = source;
      if (scale < 1) {
        resized.width = Math.max(1, Math.floor(width * scale));
        resized.height = Math.max(1, Math.floor(height * scale));
        resizedContext.imageSmoothingQuality = 'medium';
        resizedContext.drawImage(source, 0, 0, resized.width, resized.height);
        target = resized;
      }
      const blob = await new Promise<Blob | null>((resolve) => target.toBlob(resolve, 'image/jpeg', quality));
      if (!current()) return null;
      if (!blob || blob.type !== 'image/jpeg' || blob.size < 1 || blob.size > limit) continue;
      const bytes = new Uint8Array(await blob.arrayBuffer());
      if (current() && bytes.byteLength === blob.size) return bytes;
      bytes.fill(0);
      return null;
    }
    return null;
  } finally {
    source.width = 0;
    resized.width = 0;
  }
}
