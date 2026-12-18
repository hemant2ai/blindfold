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
}
