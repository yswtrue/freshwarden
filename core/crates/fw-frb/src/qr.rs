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
/// Maximum accepted total PNG pixel count (4 Mi pixels, e.g. 2048x2048).
pub const MAX_QR_PIXELS: u64 = 4 * 1024 * 1024;
/// Maximum accepted decoded pixel buffer size (32 MiB; fits 4 Mi RGBA16 pixels).
const MAX_QR_DECODE_ALLOC_BYTES: u64 = 32 * 1024 * 1024;
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

#[inline]
fn composite_onto_white(channel: u8, alpha: u8) -> u16 {
    let a = u16::from(alpha);
    let inv_a = 255u16 - a;
    (u16::from(channel) * a + 255u16 * inv_a) / 255u16
}

#[inline]
fn rgb_to_luma(r: u16, g: u16, b: u16) -> u8 {
    ((77u16 * r + 150u16 * g + 29u16 * b) / 256u16) as u8
}

/// Converts a decoded PNG into a single `width * height` grayscale buffer without materializing
/// an intermediate `RgbaImage` copy. Alpha-bearing formats are composited onto white so
/// transparent QR backgrounds remain light.
fn dynamic_image_to_luma(img: DynamicImage) -> Vec<u8> {
    match img {
        DynamicImage::ImageLuma8(buf) => buf.into_raw(),
        DynamicImage::ImageLumaA8(buf) => buf
            .pixels()
            .map(|p| composite_onto_white(p[0], p[1]) as u8)
            .collect(),
        DynamicImage::ImageRgb8(buf) => buf
            .pixels()
            .map(|p| rgb_to_luma(u16::from(p[0]), u16::from(p[1]), u16::from(p[2])))
            .collect(),
        DynamicImage::ImageRgba8(buf) => buf
            .pixels()
            .map(|p| {
                rgb_to_luma(
                    composite_onto_white(p[0], p[3]),
                    composite_onto_white(p[1], p[3]),
                    composite_onto_white(p[2], p[3]),
                )
            })
            .collect(),
        DynamicImage::ImageLuma16(buf) => buf.pixels().map(|p| (p[0] >> 8) as u8).collect(),
        DynamicImage::ImageLumaA16(buf) => buf
            .pixels()
            .map(|p| composite_onto_white((p[0] >> 8) as u8, (p[1] >> 8) as u8) as u8)
            .collect(),
        DynamicImage::ImageRgb16(buf) => buf
            .pixels()
            .map(|p| {
                rgb_to_luma(
                    u16::from((p[0] >> 8) as u8),
                    u16::from((p[1] >> 8) as u8),
                    u16::from((p[2] >> 8) as u8),
                )
            })
            .collect(),
        DynamicImage::ImageRgba16(buf) => buf
            .pixels()
            .map(|p| {
                let a = (p[3] >> 8) as u8;
                rgb_to_luma(
                    composite_onto_white((p[0] >> 8) as u8, a),
                    composite_onto_white((p[1] >> 8) as u8, a),
                    composite_onto_white((p[2] >> 8) as u8, a),
                )
            })
            .collect(),
        other => other.to_luma8().into_raw(),
    }
}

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

    if decoder.total_bytes() > MAX_QR_DECODE_ALLOC_BYTES {
        return Err(FrbError::InvalidInput {
            message: "PNG decoded size exceeds allowed QR decoding limits".to_string(),
        });
    }

    let img = DynamicImage::from_decoder(decoder).map_err(|_| FrbError::InvalidInput {
        message: "failed to decode PNG image data".to_string(),
    })?;
    let luma = dynamic_image_to_luma(img);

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
            let decoded_text = Zeroizing::new(raw_text);
            let normalized = normalize_otpauth_scheme_and_type(decoded_text.as_str());
            if let Ok(spec) = parse_otpauth_uri(normalized.as_str()) {
                let algorithm = match spec.algorithm {
                    OtpAlgorithm::Sha1 => OtpAlgorithmDto::Sha1,
                    OtpAlgorithm::Sha256 => OtpAlgorithmDto::Sha256,
                    OtpAlgorithm::Sha512 => OtpAlgorithmDto::Sha512,
                };
                let secret = Zeroizing::new(BASE32_NOPAD.encode(spec.secret.as_slice()));
                let canonical_uri = build_canonical_otpauth_uri(
                    spec.is_hotp,
                    spec.issuer.as_deref(),
                    spec.account_name.as_deref(),
                    secret.as_str(),
                    algorithm,
                    spec.digits,
                    spec.period,
                    spec.counter,
                );
                return Ok(OtpAuthSpecDto {
                    raw_uri: canonical_uri,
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

fn normalize_otpauth_scheme_and_type(raw: &str) -> Zeroizing<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .get(..20)
        .filter(|p| p.eq_ignore_ascii_case("otpauth-migration://"))
        .map(|_| &trimmed[20..])
    {
        return Zeroizing::new(format!("otpauth-migration://{rest}"));
    }
    if let Some(rest) = trimmed
        .get(..10)
        .filter(|p| p.eq_ignore_ascii_case("otpauth://"))
        .map(|_| &trimmed[10..])
    {
        if let Some((host, tail)) = rest.split_once('/') {
            return Zeroizing::new(format!("otpauth://{}/{}", host.to_ascii_lowercase(), tail));
        }
        return Zeroizing::new(format!("otpauth://{}", rest.to_ascii_lowercase()));
    }
    Zeroizing::new(trimmed.to_string())
}

fn percent_encode_uri_component(input: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_canonical_otpauth_uri(
    is_hotp: bool,
    issuer: Option<&str>,
    account_name: Option<&str>,
    secret_base32: &str,
    algorithm: OtpAlgorithmDto,
    digits: u32,
    period: u64,
    counter: Option<u64>,
) -> Zeroizing<String> {
    let otp_type = if is_hotp { "hotp" } else { "totp" };
    let label = match (issuer, account_name) {
        (Some(iss), Some(acct)) => format!(
            "{}:{}",
            percent_encode_uri_component(iss),
            percent_encode_uri_component(acct)
        ),
        (None, Some(acct)) => percent_encode_uri_component(acct),
        (Some(iss), None) => percent_encode_uri_component(iss),
        (None, None) => String::new(),
    };
    let algo_str = match algorithm {
        OtpAlgorithmDto::Sha1 => "SHA1",
        OtpAlgorithmDto::Sha256 => "SHA256",
        OtpAlgorithmDto::Sha512 => "SHA512",
    };

    use std::fmt::Write as _;

    let encoded_issuer = issuer.map(percent_encode_uri_component);
    let issuer_param_len = encoded_issuer
        .as_ref()
        .map_or(0, |s| "&issuer=".len() + s.len());
    // Pre-allocate exact upper bound so writing `secret_base32` never reallocates and leaves
    // an unzeroized copy on the heap.
    let capacity = "otpauth://".len()
        + otp_type.len()
        + 1
        + label.len()
        + "?secret=".len()
        + secret_base32.len()
        + issuer_param_len
        + "&algorithm=".len()
        + algo_str.len()
        + "&digits=".len()
        + 10
        + "&counter=".len()
        + 20;

    let mut uri = Zeroizing::new(String::with_capacity(capacity));
    uri.push_str("otpauth://");
    uri.push_str(otp_type);
    uri.push('/');
    uri.push_str(&label);
    uri.push_str("?secret=");
    uri.push_str(secret_base32);
    if let Some(iss) = encoded_issuer.as_deref() {
        uri.push_str("&issuer=");
        uri.push_str(iss);
    }
    let _ = write!(&mut *uri, "&algorithm={algo_str}&digits={digits}");
    if is_hotp {
        let _ = write!(&mut *uri, "&counter={}", counter.unwrap_or(0));
    } else {
        let _ = write!(&mut *uri, "&period={period}");
    }
    uri
}
