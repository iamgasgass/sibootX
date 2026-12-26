//! Reads a thin x86-64 executable: its segments, entry point, rebases and
//! binds. Only what a daemon built before chained fixups has.

pub struct Segment {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub offset: usize,
    pub file_size: usize,
}

pub struct Bind {
    pub address: u64,
    pub symbol: String,
    pub addend: i64,
}

pub struct Image {
    pub segments: Vec<Segment>,
    pub entry: u64,
    pub binds: Vec<Bind>,
}

const LIMIT: usize = 1 << 16;

fn bytes(d: &[u8], at: usize, n: usize) -> Result<&[u8], String> {
    at.checked_add(n).and_then(|end| d.get(at..end)).ok_or_else(|| "truncated Mach-O".to_string())
}
fn u32_at(d: &[u8], at: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(bytes(d, at, 4)?.try_into().unwrap()))
}
fn u64_at(d: &[u8], at: usize) -> Result<u64, String> {
    Ok(u64::from_le_bytes(bytes(d, at, 8)?.try_into().unwrap()))
}

fn leb(d: &[u8], at: &mut usize, signed: bool) -> Result<u64, String> {
    let (mut v, mut shift) = (0u64, 0);
    loop {
        let b = *d.get(*at).ok_or("truncated LEB128")?;
        *at += 1;
        if shift < 64 {
            v |= ((b & 0x7f) as u64) << shift;
        }
        shift += 7;
        if b & 0x80 == 0 {
            if signed && shift < 64 && b & 0x40 != 0 {
                v |= u64::MAX << shift;
            }
            return Ok(v);
        }
        if shift > 63 {
            return Err("oversized LEB128".into());
        }
    }
}

impl Image {
    pub fn parse(d: &[u8]) -> Result<Image, String> {
        if u32_at(d, 0)? != 0xfeed_facf || u32_at(d, 4)? != 0x0100_0007 || u32_at(d, 12)? != 2 {
            return Err("not an x86-64 executable".into());
        }
        let (count, mut at) = (u32_at(d, 16)?, 32);
        let mut image = Image { segments: Vec::new(), entry: 0, binds: Vec::new() };
        let (mut streams, mut entry) = (Vec::new(), None);
        for _ in 0..count {
            let (kind, size) = (u32_at(d, at)?, u32_at(d, at + 4)? as usize);
            if size < 8 {
                return Err("bad load command".into());
            }
            match kind {
                0x19 => {
                    let name = bytes(d, at + 8, 16)?;
                    let name = name.split(|&b| b == 0).next().unwrap_or(&[]);
                    let segment = Segment {
                        name: String::from_utf8_lossy(name).into_owned(),
                        address: u64_at(d, at + 24)?,
                        size: u64_at(d, at + 32)?,
                        offset: u64_at(d, at + 40)? as usize,
                        file_size: u64_at(d, at + 48)? as usize,
                    };
                    bytes(d, segment.offset, segment.file_size)?;
                    if segment.file_size as u64 > segment.size {
                        return Err("bad segment".into());
                    }
                    image.segments.push(segment);
                }
                0x22 | 0x8000_0022 => {
                    for (offset, lazy) in [(16, false), (24, false), (32, true)] {
                        let (from, n) = (u32_at(d, at + offset)? as usize, u32_at(d, at + offset + 4)? as usize);
                        streams.push((bytes(d, from, n)?, lazy));
                    }
                }
                0x8000_0028 => entry = Some(u64_at(d, at + 8)?),
                0x8000_0034 => return Err("chained fixups aren't supported".into()),
                _ => {}
            }
            at += size;
        }
        let text = image.segments.iter().find(|s| s.name == "__TEXT").ok_or("no __TEXT")?.address;
        image.entry = text.wrapping_add(entry.ok_or("no entry point")?);
        for (stream, lazy) in streams {
            image.bind(stream, lazy)?;
        }
        Ok(image)
    }

    fn bind(&mut self, d: &[u8], lazy: bool) -> Result<(), String> {
        let (mut at, mut address, mut addend, mut symbol) = (0, None, 0i64, String::new());
        while at < d.len() {
            let (op, low) = (d[at] & 0xf0, d[at] & 0x0f);
            at += 1;
            let skip = |at: &mut usize| leb(d, at, false);
            let (times, step) = match op {
                0x00 if lazy => continue,
                0x00 => break,
                0x10 | 0x30 | 0x50 => continue,
                0x20 => {
                    skip(&mut at)?;
                    continue;
                }
                0x40 => {
                    let n = d[at..].iter().position(|&b| b == 0).ok_or("unterminated symbol")?;
                    symbol = String::from_utf8_lossy(&d[at..at + n]).into_owned();
                    at += n + 1;
                    continue;
                }
                0x60 => {
                    addend = leb(d, &mut at, true)? as i64;
                    continue;
                }
                0x70 => {
                    let segment = self.segments.get(low as usize).ok_or("bad bind segment")?.address;
                    address = Some(segment.wrapping_add(skip(&mut at)?));
                    continue;
                }
                0x80 => {
                    let by = skip(&mut at)?;
                    address = address.map(|a: u64| a.wrapping_add(by));
                    continue;
                }
                0x90 => (1, 8),
                0xa0 => (1, skip(&mut at)?.wrapping_add(8)),
                0xb0 => (1, low as u64 * 8 + 8),
                0xc0 => (skip(&mut at)?, skip(&mut at)?.wrapping_add(8)),
                _ => return Err("unknown bind opcode".into()),
            };
            for _ in 0..times {
                let to = address.ok_or("bind without a segment")?;
                if self.binds.len() >= LIMIT {
                    return Err("too many binds".into());
                }
                self.binds.push(Bind { address: to, symbol: symbol.clone(), addend });
                address = Some(to.wrapping_add(step));
            }
        }
        Ok(())
    }
}
