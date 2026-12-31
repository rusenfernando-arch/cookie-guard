import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

// Pure-Node PNG encoder using zlib (no external image dependencies).
function crc32(buffer) {
  let c = 0xffffffff;
  for (let i = 0; i < buffer.length; i += 1) {
    c ^= buffer[i];
    for (let k = 0; k < 8; k += 1) {
      c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  const full = Buffer.concat([typeBuf, data]);
  crcBuf.writeUInt32BE(crc32(full), 0);
  return Buffer.concat([len, full, crcBuf]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([signature, chunk('IHDR', ihdr), chunk('IDAT', idat), chunk('IEND', Buffer.alloc(0))]);
}

function clamp(v, min = 0, max = 1) {
  return Math.max(min, Math.min(max, v));
}

function mix(a, b, t) {
  return a + (b - a) * t;
}

function blendPixel(rgba, w, x, y, r, g, b, a) {
  if (a <= 0) return;
  const idx = (y * w + x) * 4;
  const dstA = rgba[idx + 3] / 255;
  const srcA = clamp(a);
  const outA = srcA + dstA * (1 - srcA);
  if (outA <= 0) return;
  rgba[idx] = Math.round((r * srcA + rgba[idx] * dstA * (1 - srcA)) / outA);
  rgba[idx + 1] = Math.round((g * srcA + rgba[idx + 1] * dstA * (1 - srcA)) / outA);
  rgba[idx + 2] = Math.round((b * srcA + rgba[idx + 2] * dstA * (1 - srcA)) / outA);
  rgba[idx + 3] = Math.round(outA * 255);
}

// Signed distance to a rounded rectangle centered at (0, 0).
function sdRoundedBox(px, py, hx, hy, r) {
  const qx = Math.abs(px) - (hx - r);
  const qy = Math.abs(py) - (hy - r);
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - r;
}

// Crisp shield silhouette in normalized coords [-1, 1].
function insideShield(nx, ny) {
  const ax = Math.abs(nx);
  if (ny < -0.68 || ny > 0.72) return -1;
  let maxHalfWidth = 0;
  if (ny < -0.45) {
    const t = (ny + 0.68) / 0.23;
    maxHalfWidth = mix(0.28, 0.60, t);
  } else if (ny < 0.05) {
    maxHalfWidth = 0.60 - (ny + 0.45) * 0.08;
  } else {
    const t = (ny - 0.05) / 0.67;
    maxHalfWidth = Math.max(0, 0.56 * (1 - Math.pow(t, 1.35)));
  }
  return maxHalfWidth - ax;
}

function renderIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const samples = size <= 16 ? 4 : 3;

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      let sumR = 0;
      let sumG = 0;
      let sumB = 0;
      let sumA = 0;

      for (let sy = 0; sy < samples; sy += 1) {
        for (let sx = 0; sx < samples; sx += 1) {
          const u = (x + (sx + 0.5) / samples) / size;
          const v = (y + (sy + 0.5) / samples) / size;
          const nx = u * 2 - 1;
          const ny = v * 2 - 1;

          // Rounded square tile background (Deep Slate-Teal gradient)
          const boxDist = sdRoundedBox(nx, ny, 0.94, 0.94, 0.38);
          if (boxDist <= 0) {
            const gradT = clamp((u * 0.35 + v * 0.65), 0, 1);
            let r = mix(15, 17, gradT);
            let g = mix(118, 94, gradT);
            let b = mix(110, 89, gradT);

            // Subtle inner dark-slate shield body
            const sDist = insideShield(nx, ny);
            if (sDist >= 0) {
              // Crisp white shield outline ring
              const isOutline = sDist < 0.095 || ny < -0.58;
              if (isOutline) {
                r = 248;
                g = 250;
                b = 252;
              } else {
                r = mix(15, 19, gradT);
                g = mix(23, 78, gradT * 0.55);
                b = mix(42, 74, gradT * 0.6);
              }

              // Minimal cookie emblem inside shield (circle with top-right bite + 3 chips)
              const cx = nx;
              const cy = ny - 0.02;
              const cookieDist = Math.hypot(cx, cy);
              const biteDist = Math.hypot(cx - 0.24, cy + 0.20);
              if (cookieDist < 0.30 && biteDist > 0.14) {
                r = 241;
                g = 245;
                b = 249;
                // Chocolate chips in deep teal/slate
                const chip1 = Math.hypot(cx + 0.10, cy + 0.08);
                const chip2 = Math.hypot(cx + 0.04, cy - 0.14);
                const chip3 = Math.hypot(cx - 0.12, cy - 0.02);
                if (chip1 < 0.055 || chip2 < 0.05 || chip3 < 0.045) {
                  r = 15;
                  g = 118;
                  b = 110;
                }
              }
            }

            sumR += r;
            sumG += g;
            sumB += b;
            sumA += 1;
          }
        }
      }

      const denom = samples * samples;
      if (sumA > 0) {
        blendPixel(rgba, size, x, y, sumR / sumA, sumG / sumA, sumB / sumA, sumA / denom);
      }
    }
  }

  return encodePng(size, size, rgba);
}

const targets = ['extension/icons', 'public/extension/icons'];
for (const dir of targets) {
  fs.mkdirSync(dir, { recursive: true });
}

for (const size of [16, 48, 128]) {
  const png = renderIcon(size);
  for (const dir of targets) {
    fs.writeFileSync(path.join(dir, `icon${size}.png`), png);
  }
  console.log(`Generated icon${size}.png (${png.length} bytes)`);
}
