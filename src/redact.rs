//! On-device RGBA frame PII redactor (runs before frames leave the machine).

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
    pub fn new(width: u32, height: u32, fill: [u8; 4]) -> Self {
        let total = (width as usize) * (height as usize);
        let mut pixels = Vec::with_capacity(total * 4);
        for _ in 0..total {
            pixels.extend_from_slice(&fill);
        }
        Self { width, height, pixels }
    }

    pub fn redact_region(&mut self, region: RedactRegion) {
        let x_end = (region.x.saturating_add(region.width)).min(self.width);
        let y_end = (region.y.saturating_add(region.height)).min(self.height);
        for py in region.y.min(self.height)..y_end {
            for px in region.x.min(self.width)..x_end {
                let idx = ((py as usize) * (self.width as usize) + (px as usize)) * 4;
                self.pixels[idx] = 0;
                self.pixels[idx + 1] = 0;
                self.pixels[idx + 2] = 0;
                self.pixels[idx + 3] = 255;
            }
        }
    }

    pub fn blackout_all(&mut self) {
        self.redact_region(RedactRegion {
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
        });
    }

    pub fn pixel_at(&self, x: u32, y: u32) -> [u8; 4] {
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        [self.pixels[idx], self.pixels[idx + 1], self.pixels[idx + 2], self.pixels[idx + 3]]
    }

    /// Encode frame as an uncompressed 32-bit BGRA BMP image (top-down).
    pub fn to_bmp_bytes(&self) -> Vec<u8> {
        let pixel_bytes = (self.width as usize) * (self.height as usize) * 4;
        let file_size = (54 + pixel_bytes) as u32;
        let mut buf = Vec::with_capacity(file_size as usize);
        buf.extend_from_slice(b"BM");
        buf.extend_from_slice(&file_size.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&54u32.to_le_bytes());
        // DIB BITMAPINFOHEADER (40 bytes)
        buf.extend_from_slice(&40u32.to_le_bytes());
        buf.extend_from_slice(&(self.width as i32).to_le_bytes());
        buf.extend_from_slice(&(-(self.height as i32)).to_le_bytes()); // top-down
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&32u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        for chunk in self.pixels.chunks_exact(4) {
            buf.push(chunk[2]); // B
            buf.push(chunk[1]); // G
            buf.push(chunk[0]); // R
            buf.push(chunk[3]); // A
        }
        buf
    }

    /// Decode an uncompressed 32-bit top-down or bottom-up BMP into an RgbaFrame.
    pub fn from_bmp_bytes(data: &[u8]) -> Result<Self, String> {
        if data.len() < 54 || &data[0..2] != b"BM" {
            return Err("Invalid BMP header".into());
        }
        let offset = u32::from_le_bytes(data[10..14].try_into().unwrap()) as usize;
        let width = i32::from_le_bytes(data[18..22].try_into().unwrap());
        let raw_h = i32::from_le_bytes(data[22..26].try_into().unwrap());
        let bpp = u16::from_le_bytes(data[28..30].try_into().unwrap());
        if width <= 0 || raw_h == 0 || bpp != 32 {
            return Err("Only positive-width 32-bit uncompressed BMP is supported".into());
        }
        let top_down = raw_h < 0;
        let height = raw_h.unsigned_abs();
        let w = width as usize;
        let h = height as usize;
        let expected = offset + w * h * 4;
        if data.len() < expected {
            return Err("Truncated BMP pixel data".into());
        }
        let mut pixels = vec![0u8; w * h * 4];
        for row in 0..h {
            let src_row = if top_down { row } else { h - 1 - row };
            let src_start = offset + src_row * w * 4;
            let dst_start = row * w * 4;
            for col in 0..w {
                let s = src_start + col * 4;
                let d = dst_start + col * 4;
                pixels[d] = data[s + 2];     // R
                pixels[d + 1] = data[s + 1]; // G
                pixels[d + 2] = data[s];     // B
                pixels[d + 3] = data[s + 3]; // A
            }
        }
        Ok(Self { width: width as u32, height, pixels })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_pii_region_to_solid_black() {
        let mut frame = RgbaFrame::new(100, 100, [255, 255, 255, 255]);
        frame.redact_region(RedactRegion { x: 10, y: 10, width: 20, height: 15 });
        assert_eq!(frame.pixel_at(15, 15), [0, 0, 0, 255]);
        assert_eq!(frame.pixel_at(0, 0), [255, 255, 255, 255]);
    }

    #[test]
    fn bmp_roundtrip_preserves_redaction() {
        let mut frame = RgbaFrame::new(16, 16, [120, 200, 240, 255]);
        frame.redact_region(RedactRegion { x: 2, y: 2, width: 4, height: 4 });
        let bytes = frame.to_bmp_bytes();
        let decoded = RgbaFrame::from_bmp_bytes(&bytes).unwrap();
        assert_eq!(decoded.pixel_at(3, 3), [0, 0, 0, 255]);
        assert_eq!(decoded.pixel_at(0, 0), [120, 200, 240, 255]);
    }
}
