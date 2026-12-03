//! PNG without an image library (a-Shell's png.py): what siboot X needs of
//! pictures is an app icon the user chose (the page sends it as a square
//! PNG, 512 px, drawn on white) checked, and made into the icon files
//! signing puts in the app. 8-bit PNGs, not interlaced: grey, RGB, grey and
//! alpha, RGBA (what browsers' canvases and Xcode write).

use std::io::{Read, Write};

const SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const MOST: u32 = 2048;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// (width, height, RGB bytes) of an 8-bit, not interlaced PNG, alpha put
/// over white (iOS shows an icon's see-through parts black).
pub fn decode(data: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    if !data.starts_with(SIGNATURE) {
        return Err("not a PNG".into());
    }
    let (mut at, mut ihdr, mut idat) = (8usize, None, Vec::new());
    while at + 8 <= data.len() {
        let n = u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
        let kind = &data[at + 4..at + 8];
        let body = data.get(at + 8..at + 8 + n).ok_or("a cut PNG")?;
        match kind {
            b"IHDR" => ihdr = Some(body),
            b"IDAT" => idat.extend_from_slice(body),
            b"IEND" => break,
            _ => {}
        }
        at += 12 + n;
    }
    let ihdr = ihdr.filter(|h| h.len() == 13).ok_or("a PNG without its header")?;
    let width = u32::from_be_bytes(ihdr[0..4].try_into().unwrap());
    let height = u32::from_be_bytes(ihdr[4..8].try_into().unwrap());
    let (depth, color, interlace) = (ihdr[8], ihdr[9], ihdr[12]);
    let channels = match color { 0 => 1, 2 => 3, 4 => 2, 6 => 4, _ => 0 };
    if depth != 8 || channels == 0 || interlace != 0 {
        return Err("only 8-bit PNGs that are not interlaced".into());
    }
    if !(1..=MOST).contains(&width) || !(1..=MOST).contains(&height) {
        return Err("too big".into());
    }
    let stride = width as usize * channels;
    let mut raw = Vec::new();
    flate2::read::ZlibDecoder::new(&idat[..]).take(((stride + 1) * height as usize + 1) as u64)
        .read_to_end(&mut raw).map_err(|e| format!("damaged: {e}"))?;
    if raw.len() != (stride + 1) * height as usize {
        return Err("damaged: wrong size".into());
    }
    let pixels = unfilter(&raw, stride, height as usize, channels)?;
    Ok((width, height, to_rgb(&pixels, channels)))
}

/// The rows of a PNG's image data with their filters undone.
fn unfilter(raw: &[u8], stride: usize, height: usize, bpp: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; stride * height];
    let mut prior = vec![0u8; stride];
    for y in 0..height {
        let at = y * (stride + 1);
        let kind = raw[at];
        let mut row = raw[at + 1..at + 1 + stride].to_vec();
        match kind {
            0 => {}
            1 => for i in bpp..stride { row[i] = row[i].wrapping_add(row[i - bpp]); },
            2 => for i in 0..stride { row[i] = row[i].wrapping_add(prior[i]); },
            3 => for i in 0..stride {
                let left = if i >= bpp { row[i - bpp] as u16 } else { 0 };
                row[i] = row[i].wrapping_add(((left + prior[i] as u16) >> 1) as u8);
            },
            4 => for i in 0..stride {
                let a = if i >= bpp { row[i - bpp] as i16 } else { 0 };
                let b = prior[i] as i16;
                let c = if i >= bpp { prior[i - bpp] as i16 } else { 0 };
                let p = a + b - c;
                let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
                let pick = if pa <= pb && pa <= pc { a } else if pb <= pc { b } else { c };
                row[i] = row[i].wrapping_add(pick as u8);
            },
            k => return Err(format!("damaged: filter {k}")),
        }
        out[y * stride..(y + 1) * stride].copy_from_slice(&row);
        prior = row;
    }
    Ok(out)
}

fn to_rgb(pixels: &[u8], channels: usize) -> Vec<u8> {
    match channels {
        3 => pixels.to_vec(),
        1 => pixels.iter().flat_map(|&v| [v, v, v]).collect(),
        _ => pixels.chunks_exact(channels).flat_map(|p| {
            let a = p[channels - 1] as u32;
            let over = |v: u8| ((v as u32 * a + 255 * (255 - a) + 127) / 255) as u8;
            if channels == 2 { let g = over(p[0]); [g, g, g] } else { [over(p[0]), over(p[1]), over(p[2])] }
        }).collect(),
    }
}

/// An RGB PNG (8-bit, no filters).
pub fn encode(width: u32, height: u32, rgb: &[u8]) -> Vec<u8> {
    let stride = width as usize * 3;
    let mut rows = Vec::with_capacity((stride + 1) * height as usize);
    for y in 0..height as usize {
        rows.push(0);
        rows.extend_from_slice(&rgb[y * stride..(y + 1) * stride]);
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    let _ = z.write_all(&rows);
    let idat = z.finish().unwrap_or_default();
    let mut out = SIGNATURE.to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &idat);
    chunk(&mut out, b"IEND", &[]);
    out
}

/// The middle square of an RGB picture: (side, RGB bytes).
pub fn square(width: u32, height: u32, rgb: &[u8]) -> (u32, Vec<u8>) {
    let side = width.min(height) as usize;
    let (left, top) = ((width as usize - side) / 2, (height as usize - side) / 2);
    let mut out = Vec::with_capacity(side * side * 3);
    for y in top..top + side {
        let at = (y * width as usize + left) * 3;
        out.extend_from_slice(&rgb[at..at + side * 3]);
    }
    (side as u32, out)
}

/// A square RGB picture of `side` px made `size` px: averaged down by a
/// whole factor first, then sampled bilinearly (fine for icons).
pub fn resized(side: u32, rgb: &[u8], size: u32) -> Vec<u8> {
    let (mut side, mut rgb) = (side as usize, rgb.to_vec());
    let size = size as usize;
    let k = (side / size).max(1);
    if k > 1 {
        let small = side / k;
        let mut out = vec![0u8; small * small * 3];
        let n = (k * k) as u32;
        for y in 0..small {
            for x in 0..small {
                for c in 0..3 {
                    let mut total = 0u32;
                    for dy in 0..k {
                        for dx in 0..k {
                            total += rgb[((y * k + dy) * side + x * k + dx) * 3 + c] as u32;
                        }
                    }
                    out[(y * small + x) * 3 + c] = ((total + n / 2) / n) as u8;
                }
            }
        }
        side = small;
        rgb = out;
    }
    if side == size {
        return rgb;
    }
    let mut out = vec![0u8; size * size * 3];
    let scale = side as f64 / size as f64;
    for y in 0..size {
        let fy = ((y as f64 + 0.5) * scale - 0.5).max(0.0);
        let y0 = (fy as usize).min(side - 1);
        let (y1, wy) = ((y0 + 1).min(side - 1), fy - fy.floor());
        for x in 0..size {
            let fx = ((x as f64 + 0.5) * scale - 0.5).max(0.0);
            let x0 = (fx as usize).min(side - 1);
            let (x1, wx) = ((x0 + 1).min(side - 1), fx - fx.floor());
            for c in 0..3 {
                let p = |yy: usize, xx: usize| rgb[(yy * side + xx) * 3 + c] as f64;
                let a = p(y0, x0) * (1.0 - wx) + p(y0, x1) * wx;
                let b = p(y1, x0) * (1.0 - wx) + p(y1, x1) * wx;
                out[(y * size + x) * 3 + c] = (a * (1.0 - wy) + b * wy + 0.5) as u8;
            }
        }
    }
    out
}

/// The user's picture as square RGB PNGs of each of `sizes` px: its middle
/// square, made smaller.
pub fn icon_files(picture: &[u8], sizes: &[u32]) -> Result<Vec<Vec<u8>>, String> {
    let (w, h, rgb) = decode(picture)?;
    let (side, sq) = square(w, h, &rgb);
    Ok(sizes.iter().map(|&px| encode(px, px, &resized(side, &sq, px))).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_sizes() {
        let (w, h) = (40u32, 30u32);
        let rgb: Vec<u8> = (0..w * h * 3).map(|i| (i % 251) as u8).collect();
        let png = encode(w, h, &rgb);
        assert_eq!(decode(&png).unwrap(), (w, h, rgb.clone()));
        let (side, sq) = square(w, h, &rgb);
        assert_eq!(side, 30);
        assert_eq!(&sq[..3], &rgb[15..18]);
        let files = icon_files(&png, &[120, 15, 7]).unwrap();
        for (f, px) in files.iter().zip([120, 15, 7]) {
            let (fw, fh, _) = decode(f).unwrap();
            assert_eq!((fw, fh), (px, px));
        }
        assert!(decode(b"nope").is_err());
        assert_eq!(crc32(b"IEND"), 0xAE42_6082);
    }

    #[test]
    fn alpha_goes_over_white() {
        assert_eq!(to_rgb(&[0, 0, 0, 0, 10, 20, 30, 255], 4), vec![255, 255, 255, 10, 20, 30]);
        assert_eq!(to_rgb(&[0, 0], 2), vec![255, 255, 255]);
    }
}
