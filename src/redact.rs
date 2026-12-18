//! In-memory RGBA frame region redaction and bounded 32-bit BMP I/O.

const BMP_HEADER_BYTES: usize = 54;
const MAX_FRAME_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedactRegion {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone)]
pub struct RgbaFrame {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

impl RgbaFrame {
    pub fn new(width: u32, height: u32, fill: [u8; 4]) -> Result<Self, String> {
        let pixel_bytes = checked_pixel_bytes(width, height)?;
        let mut pixels = zeroed_buffer(pixel_bytes)?;
        for pixel in pixels.as_chunks_mut::<4>().0 {
            *pixel = fill;
        }
        Ok(Self {
            width,
            height,
            pixels,
        })
    }

    pub fn redact_region(&mut self, region: RedactRegion) -> Result<(), String> {
        let expected = checked_pixel_bytes(self.width, self.height)?;
        if self.pixels.len() != expected {
            return Err("Frame pixel buffer does not match its dimensions".into());
        }
        let x_end = region.x.saturating_add(region.width).min(self.width);
        let y_end = region.y.saturating_add(region.height).min(self.height);
        for py in region.y.min(self.height)..y_end {
            for px in region.x.min(self.width)..x_end {
                let index = pixel_offset(self.width, px, py)?;
                self.pixels[index..index + 4].copy_from_slice(&[0, 0, 0, 255]);
            }
        }
        Ok(())
    }

    pub fn blackout_all(&mut self) -> Result<(), String> {
        self.redact_region(RedactRegion {
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
        })
    }

    pub fn pixel_at(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        if self.pixels.len() != checked_pixel_bytes(self.width, self.height).ok()? {
            return None;
        }
        let index = pixel_offset(self.width, x, y).ok()?;
        let end = index.checked_add(4)?;
        let pixel = self.pixels.get(index..end)?;
        Some([pixel[0], pixel[1], pixel[2], pixel[3]])
    }

    /// Encode an uncompressed 32-bit BGRA BMP image (top-down).
    pub fn to_bmp_bytes(&self) -> Result<Vec<u8>, String> {
        let pixel_bytes = checked_pixel_bytes(self.width, self.height)?;
        if self.pixels.len() != pixel_bytes {
            return Err("Frame pixel buffer does not match its dimensions".into());
        }
        let file_size = BMP_HEADER_BYTES
            .checked_add(pixel_bytes)
            .ok_or_else(|| "BMP file size overflow".to_string())?;
        let file_size_u32 =
            u32::try_from(file_size).map_err(|_| "BMP exceeds the 32-bit file size limit")?;
        let width_i32 =
            i32::try_from(self.width).map_err(|_| "BMP width exceeds signed 32-bit range")?;
        let height_i32 =
            i32::try_from(self.height).map_err(|_| "BMP height exceeds signed 32-bit range")?;
        let pixel_bytes_u32 =
            u32::try_from(pixel_bytes).map_err(|_| "BMP pixel data exceeds 32-bit size")?;

        let mut buf = Vec::new();
        buf.try_reserve_exact(file_size)
            .map_err(|error| format!("Could not allocate BMP output buffer: {error}"))?;
        buf.extend_from_slice(b"BM");
        buf.extend_from_slice(&file_size_u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(BMP_HEADER_BYTES as u32).to_le_bytes());
        buf.extend_from_slice(&40u32.to_le_bytes());
        buf.extend_from_slice(&width_i32.to_le_bytes());
        buf.extend_from_slice(&(-height_i32).to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&32u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&pixel_bytes_u32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        for pixel in self.pixels.as_chunks::<4>().0 {
            buf.extend_from_slice(&[pixel[2], pixel[1], pixel[0], pixel[3]]);
        }
        Ok(buf)
    }

    /// Decode an uncompressed 32-bit top-down or bottom-up BMP.
    pub fn from_bmp_bytes(data: &[u8]) -> Result<Self, String> {
        if data.len() < BMP_HEADER_BYTES || &data[0..2] != b"BM" {
            return Err("Invalid BMP header".into());
        }

        let declared_file_size = read_u32(data, 2)? as usize;
        let offset = read_u32(data, 10)? as usize;
        let dib_size = read_u32(data, 14)? as usize;
        let dib_end = 14usize
            .checked_add(dib_size)
            .ok_or_else(|| "BMP DIB header size overflow".to_string())?;
        if dib_size < 40 || dib_end > data.len() || offset < dib_end {
            return Err("Invalid BMP DIB header or pixel offset".into());
        }

        let width = read_i32(data, 18)?;
        let raw_height = read_i32(data, 22)?;
        let planes = read_u16(data, 26)?;
        let bits_per_pixel = read_u16(data, 28)?;
        let compression = read_u32(data, 30)?;
        let declared_image_size = read_u32(data, 34)? as usize;
        if width <= 0 || raw_height == 0 || planes != 1 || bits_per_pixel != 32 || compression != 0
        {
            return Err("Only positive-width, 32-bit uncompressed BMP is supported".into());
        }

        let height = raw_height.unsigned_abs();
        let pixel_bytes = checked_pixel_bytes(width as u32, height)?;
        if declared_image_size != 0 && declared_image_size != pixel_bytes {
            return Err("BMP image-size field does not match the pixel data".into());
        }
        let pixel_end = offset
            .checked_add(pixel_bytes)
            .ok_or_else(|| "BMP pixel data bounds overflow".to_string())?;
        if pixel_end > data.len()
            || (declared_file_size != 0
                && (declared_file_size < pixel_end || declared_file_size > data.len()))
        {
            return Err("Truncated or inconsistent BMP pixel data".into());
        }

        let width_usize = width as usize;
        let height_usize = height as usize;
        let row_bytes = width_usize
            .checked_mul(4)
            .ok_or_else(|| "BMP row size overflow".to_string())?;
        let mut pixels = zeroed_buffer(pixel_bytes)?;
        let top_down = raw_height < 0;
        for row in 0..height_usize {
            let source_row = if top_down {
                row
            } else {
                height_usize - 1 - row
            };
            let source_start = offset
                .checked_add(
                    source_row
                        .checked_mul(row_bytes)
                        .ok_or_else(|| "BMP row offset overflow".to_string())?,
                )
                .ok_or_else(|| "BMP row offset overflow".to_string())?;
            let target_start = row
                .checked_mul(row_bytes)
                .ok_or_else(|| "Frame row offset overflow".to_string())?;
            for column in 0..width_usize {
                let source = source_start
                    .checked_add(
                        column
                            .checked_mul(4)
                            .ok_or_else(|| "BMP pixel offset overflow".to_string())?,
                    )
                    .ok_or_else(|| "BMP pixel offset overflow".to_string())?;
                let target = target_start
                    .checked_add(
                        column
                            .checked_mul(4)
                            .ok_or_else(|| "Frame pixel offset overflow".to_string())?,
                    )
                    .ok_or_else(|| "Frame pixel offset overflow".to_string())?;
                pixels[target..target + 4].copy_from_slice(&[
                    data[source + 2],
                    data[source + 1],
                    data[source],
                    data[source + 3],
                ]);
            }
        }
        Ok(Self {
            width: width as u32,
            height,
            pixels,
        })
    }
}

fn checked_pixel_bytes(width: u32, height: u32) -> Result<usize, String> {
    if width == 0 || height == 0 || width > i32::MAX as u32 || height > i32::MAX as u32 {
        return Err("Frame dimensions must be positive signed 32-bit values".into());
    }
    let bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or_else(|| "Frame dimensions overflow".to_string())?;
    if bytes > MAX_FRAME_BYTES {
        return Err("Frame exceeds the 256 MiB safety limit".into());
    }
    Ok(bytes)
}

fn zeroed_buffer(size: usize) -> Result<Vec<u8>, String> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(size)
        .map_err(|error| format!("Could not allocate {size} bytes: {error}"))?;
    buffer.resize(size, 0);
    Ok(buffer)
}

fn pixel_offset(width: u32, x: u32, y: u32) -> Result<usize, String> {
    (y as usize)
        .checked_mul(width as usize)
        .and_then(|row| row.checked_add(x as usize))
        .and_then(|pixel| pixel.checked_mul(4))
        .ok_or_else(|| "Pixel offset overflow".into())
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or_else(|| "Truncated BMP header".to_string())?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| "Truncated BMP header".to_string())?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_i32(data: &[u8], offset: usize) -> Result<i32, String> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| "Truncated BMP header".to_string())?;
    Ok(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_pii_region_to_solid_black() {
        let mut frame = RgbaFrame::new(100, 100, [255, 255, 255, 255]).unwrap();
        frame
            .redact_region(RedactRegion {
                x: 10,
                y: 10,
                width: 20,
                height: 15,
            })
            .unwrap();
        assert_eq!(frame.pixel_at(15, 15), Some([0, 0, 0, 255]));
        assert_eq!(frame.pixel_at(0, 0), Some([255, 255, 255, 255]));
        assert_eq!(frame.pixel_at(100, 100), None);
    }

    #[test]
    fn bmp_roundtrip_preserves_redaction() {
        let mut frame = RgbaFrame::new(16, 16, [120, 200, 240, 255]).unwrap();
        frame
            .redact_region(RedactRegion {
                x: 2,
                y: 2,
                width: 4,
                height: 4,
            })
            .unwrap();
        let bytes = frame.to_bmp_bytes().unwrap();
        let decoded = RgbaFrame::from_bmp_bytes(&bytes).unwrap();
        assert_eq!(decoded.pixel_at(3, 3), Some([0, 0, 0, 255]));
        assert_eq!(decoded.pixel_at(0, 0), Some([120, 200, 240, 255]));
    }

    #[test]
    fn rejects_invalid_offsets_oversized_dimensions_and_bad_headers() {
        let valid = RgbaFrame::new(2, 2, [1, 2, 3, 255])
            .unwrap()
            .to_bmp_bytes()
            .unwrap();

        let mut bad_offset = valid.clone();
        bad_offset[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(RgbaFrame::from_bmp_bytes(&bad_offset).is_err());

        let mut huge = valid.clone();
        huge[18..22].copy_from_slice(&i32::MAX.to_le_bytes());
        huge[22..26].copy_from_slice(&i32::MAX.to_le_bytes());
        assert!(RgbaFrame::from_bmp_bytes(&huge).is_err());

        let mut min_height = valid.clone();
        min_height[22..26].copy_from_slice(&i32::MIN.to_le_bytes());
        assert!(RgbaFrame::from_bmp_bytes(&min_height).is_err());

        let mut compressed = valid.clone();
        compressed[30..34].copy_from_slice(&1u32.to_le_bytes());
        assert!(RgbaFrame::from_bmp_bytes(&compressed).is_err());

        assert!(RgbaFrame::from_bmp_bytes(&valid[..53]).is_err());
        assert!(RgbaFrame::new(u32::MAX, u32::MAX, [0; 4]).is_err());
    }

    #[test]
    fn rejects_inconsistent_public_frame_buffer() {
        let frame = RgbaFrame {
            width: 1,
            height: 1,
            pixels: vec![],
        };
        assert!(frame.to_bmp_bytes().is_err());
    }
}
