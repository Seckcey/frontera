// Looks at the picture of a tile before the browser decodes it. It has to be exactly as large as its place, and it has nothing in it
// that the Windows encoder does not write for a tile: no animation, no rotation, no colors of its own and no notes. Whole pictures
// have their own check in staff-jpeg.ts.

import { type Tile, TILE_WIDTH, type TileRect } from './staff-console-records';
import { readJpegSize } from './staff-jpeg';

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const PNG_PARTS = /^IHDR( sRGB)?( gAMA)?( IDAT)+ IEND$/;

function isTilePng(png: Uint8Array, { width, height }: TileRect): boolean {
  if (!PNG_SIGNATURE.every((byte, at) => png[at] === byte)) return false;
  // What every part but the pixels has to say: this size, 8 bits for each of red, green and blue, not interlaced, the usual colors.
  const known: Readonly<Record<string, readonly number[]>> = {
    IHDR: [0, 0, width >> 8, width & 255, 0, 0, height >> 8, height & 255, 8, 2, 0, 0, 0], sRGB: [0], gAMA: [0, 0, 0xb1, 0x8f], IEND: [],
  };
  const view = new DataView(png.buffer, png.byteOffset, png.byteLength);
  const names: string[] = [];
  let at = PNG_SIGNATURE.length;
  while (png.length - at >= 12) { // A length, a name and a checksum.
    const size = view.getUint32(at);
    const name = String.fromCharCode(...png.subarray(at + 4, at + 8));
    if (size > png.length - at - 12) return false;
    const data = png.subarray(at + 8, at + 8 + size);
    if (name !== 'IDAT' && (known[name]?.length !== size || !data.every((byte, index) => byte === known[name]![index]))) return false;
    names.push(name);
    at += 12 + size;
  }
  return at === png.length && PNG_PARTS.test(names.join(' '));
}

function isTileJpeg(jpeg: Uint8Array, { width, height }: TileRect): boolean {
  const size = readJpegSize(jpeg, TILE_WIDTH);
  if (!size || size.width !== width || size.height !== height) return false;
  // Past the parts that Windows writes before the frame header. The check above has come the same way.
  let at = 2;
  while (jpeg[at] === 0xff && [0xe0, 0xdb, 0xc4].includes(jpeg[at + 1]!)) at += 2 + (jpeg[at + 2]! << 8 | jpeg[at + 3]!);
  // Baseline, with three parts that all have every pixel (4:4:4). With fewer, small colored text would be blurred.
  return jpeg[at] === 0xff && jpeg[at + 1] === 0xc0 && jpeg[at + 9] === 3 && [11, 14, 17].every((part) => jpeg[at + part] === 0x11);
}

export const tilePictureFits = (tile: Tile, place: TileRect): boolean =>
  tile.format === 'png' ? isTilePng(tile.data, place) : isTileJpeg(tile.data, place);
