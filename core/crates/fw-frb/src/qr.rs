use std::io::Cursor;

use data_encoding::BASE32_NOPAD;
use fw_core::{parse_otpauth_uri, OtpAlgorithm};
use image::codecs::png::PngDecoder;
use image::{DynamicImage, ImageDecoder, Limits};
use zeroize::Zeroizing;

use crate::dto::{FrbError, OtpAlgorithmDto, OtpAuthSpecDto};

/// Maximum accepted encoded PNG size for QR decoding (8 MiB).
pub const MAX_QR_PNG_BYTES: usize = 8 * 1024 * 1024;
/// Maximum accepted PNG width or height in pixels.
pub const MAX_QR_DIMENSION: u32 = 4096;
/// Maximum accepted total PNG pixel count.
pub const MAX_QR_PIXELS: u64 = 16 * 1024 * 1024;
const MAX_QR_DECODE_ALLOC_BYTES: u64 = 64 * 1024 * 1024;
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Decodes an `otpauth://` or `otpauth-migration://` QR code from PNG image bytes.
///
/// Uses pure-Rust `image` (PNG-only, bounded limits) and `rqrr` with `fw-core::parse_otpauth_uri`.
pub fn decode_otpauth_qr_png(png_bytes: &[u8]) -> Result<OtpAuthSpecDto, FrbError> {
    if png_bytes.is_empty() {
        return Err(FrbError::InvalidInput {
            message: "QR PNG payload is empty".to_string(),
        });
    }
    if png_bytes.len() > MAX_QR_PNG_BYTES {
        return Err(FrbError::InvalidInput {
            message: format!("QR PNG payload exceeds maximum {MAX_QR_PNG_BYTES} bytes"),
        });
    }
    if png_bytes.len() < PNG_MAGIC.len() || &png_bytes[..PNG_MAGIC.len()] != PNG_MAGIC {
        return Err(FrbError::InvalidInput {
            message: "QR image must be a valid PNG".to_string(),
        });
    }

    let mut decoder =
        PngDecoder::new(Cursor::new(png_bytes)).map_err(|_| FrbError::InvalidInput {
            message: "malformed PNG image header".to_string(),
        })?;

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_QR_DIMENSION);
    limits.max_image_height = Some(MAX_QR_DIMENSION);
    limits.max_alloc = Some(MAX_QR_DECODE_ALLOC_BYTES);
    decoder
        .set_limits(limits)
        .map_err(|_| FrbError::InvalidInput {
            message: "PNG image exceeds allowed decoding limits".to_string(),
        })?;

    let (width, height) = decoder.dimensions();
    if width == 0
        || height == 0
        || width > MAX_QR_DIMENSION
        || height > MAX_QR_DIMENSION
        || u64::from(width) * u64::from(height) > MAX_QR_PIXELS
    {
        return Err(FrbError::InvalidInput {
            message: "PNG dimensions exceed allowed QR decoding limits".to_string(),
        });
    }

    let has_alpha = decoder.color_type().has_alpha();
    let img = DynamicImage::from_decoder(decoder).map_err(|_| FrbError::InvalidInput {
        message: "failed to decode PNG image data".to_string(),
    })?;

    let luma: Vec<u8> = if has_alpha {
        let rgba = img.to_rgba8();
        rgba.pixels()
            .map(|p| {
                // Composite onto a white background so transparent QR backgrounds stay light.
                let a = u16::from(p[3]);
                let inv_a = 255u16 - a;
                let r = (u16::from(p[0]) * a + 255u16 * inv_a) / 255u16;
                let g = (u16::from(p[1]) * a + 255u16 * inv_a) / 255u16;
                let b = (u16::from(p[2]) * a + 255u16 * inv_a) / 255u16;
                ((77u16 * r + 150u16 * g + 29u16 * b) / 256u16) as u8
            })
            .collect()
    } else {
        img.to_luma8().into_raw()
    };

    let w = width as usize;
    let h = height as usize;
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| luma[y * w + x]);
    let grids = prepared.detect_grids();
    if grids.is_empty() {
        return Err(FrbError::InvalidInput {
            message: "no QR code found in PNG image".to_string(),
        });
    }

    let mut decoded_any = false;
    for grid in grids {
        if let Ok((_meta, raw_text)) = grid.decode() {
            decoded_any = true;
            let raw_uri = Zeroizing::new(raw_text);
            if let Ok(spec) = parse_otpauth_uri(raw_uri.as_str()) {
                let algorithm = match spec.algorithm {
                    OtpAlgorithm::Sha1 => OtpAlgorithmDto::Sha1,
                    OtpAlgorithm::Sha256 => OtpAlgorithmDto::Sha256,
                    OtpAlgorithm::Sha512 => OtpAlgorithmDto::Sha512,
                };
                let secret = Zeroizing::new(BASE32_NOPAD.encode(spec.secret.as_slice()));
                return Ok(OtpAuthSpecDto {
                    raw_uri,
                    secret,
                    issuer: spec.issuer,
                    account_name: spec.account_name,
                    algorithm,
                    digits: spec.digits,
                    period: spec.period,
                    is_hotp: spec.is_hotp,
                    counter: spec.counter,
                });
            }
        }
    }

    if decoded_any {
        Err(FrbError::InvalidInput {
            message: "QR code does not contain a valid otpauth:// URI".to_string(),
        })
    } else {
        Err(FrbError::InvalidInput {
            message: "failed to decode QR code payload".to_string(),
        })
    }
}
