use super::FileStreamHasher;
use super::MediaHashKind;
use eyre::Context;
use facet::Facet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Combined raw-file and metadata-stripped media digests computed in a single streaming pass.
#[derive(Clone, Debug, Eq, Facet, PartialEq)]
#[facet(deny_unknown_fields)]
pub struct FileHashBundle {
    /// Lowercase hex `SHA-256` over every raw byte of the file.
    pub file_sha256: String,
    /// Lowercase hex `SHA-256` over the compressed media payload (metadata-stripped for JPEG,
    /// equal to `file_sha256` for non-JPEG or non-standard streams).
    pub media_payload_hash: String,
    /// Exact byte count hashed.
    pub size_bytes: u64,
    /// Which algorithm produced `media_payload_hash`.
    pub media_hash_kind: MediaHashKind,
}

impl FileHashBundle {
    /// Stream a file from disk and compute both `file_sha256` and `media_payload_hash` in one pass.
    ///
    /// # Errors
    /// Returns an error if opening or reading `path` fails.
    pub fn compute_from_path(path: &Path) -> eyre::Result<Self> {
        let file = File::open(path)
            .with_context(|| format!("failed to open '{}' for hashing", path.display()))?;
        Self::compute_from_reader(file)
            .with_context(|| format!("failed to read '{}' for hashing", path.display()))
    }

    /// Stream bytes from `reader` and compute both digests in a single pass.
    ///
    /// # Errors
    /// Returns an error if reading from `reader` fails.
    pub fn compute_from_reader<R: Read>(mut reader: R) -> eyre::Result<Self> {
        let mut hasher = FileStreamHasher::new();
        let mut buffer = vec![0_u8; HASH_CHUNK_BYTES];
        loop {
            let read_count = reader.read(&mut buffer)?;
            if read_count == 0 {
                break;
            }
            hasher.update(&buffer[..read_count]);
        }
        Ok(hasher.finish())
    }

    /// Compute both digests directly from an in-memory byte slice.
    #[must_use]
    pub fn compute_from_bytes(bytes: &[u8]) -> Self {
        let mut hasher = FileStreamHasher::new();
        hasher.update(bytes);
        hasher.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_jpeg(extra_metadata_segments: &[&[u8]]) -> Vec<u8> {
        let mut bytes = Vec::new();
        // SOI
        bytes.extend_from_slice(&[0xFF, 0xD8]);
        for seg in extra_metadata_segments {
            bytes.extend_from_slice(seg);
        }
        // DQT (marker 0xDB, length 6 -> 4 payload bytes)
        bytes.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x06, 0x00, 0x10, 0x11, 0x12]);
        // SOF0 (marker 0xC0, length 8 -> 6 payload bytes)
        bytes.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x08, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01]);
        // SOS (marker 0xDA, length 4 -> 2 payload bytes)
        bytes.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00]);
        // Entropy-coded scan with byte-stuffed 0xFF00 and restart marker RST0 (0xFFD0)
        bytes.extend_from_slice(&[0x12, 0x34, 0xFF, 0x00, 0x56, 0xFF, 0xD0, 0x78, 0x9A]);
        // EOI
        bytes.extend_from_slice(&[0xFF, 0xD9]);
        bytes
    }

    fn make_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len() + 2).expect("segment length fits in u16");
        let mut out = Vec::with_capacity(payload.len() + 4);
        out.push(0xFF);
        out.push(marker);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn jpeg_metadata_tags_change_file_sha_but_preserve_media_payload_hash() {
        let bare = synthetic_jpeg(&[]);
        let app0_jfif = make_segment(0xE0, b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00");
        let app1_xmp = make_segment(
            0xE1,
            b"http://ns.adobe.com/xap/1.0/\0<dc:subject>vacation;sunset</dc:subject>",
        );
        let app10_ms_padding = make_segment(0xEA, &[0x1C, 0xEA, 0x00, 0x00, 0x00, 0x08]);
        let app13_iptc = make_segment(0xED, b"Photoshop 3.0\0tag-data");
        let com_comment = make_segment(0xFE, b"tagged on desktop");

        let tagged = synthetic_jpeg(&[
            &app0_jfif,
            &app1_xmp,
            &app10_ms_padding,
            &app13_iptc,
            &com_comment,
        ]);

        let bare_hashes = FileHashBundle::compute_from_bytes(&bare);
        let tagged_hashes = FileHashBundle::compute_from_bytes(&tagged);

        assert_eq!(
            bare_hashes.media_hash_kind,
            MediaHashKind::JpegPayloadSha256
        );
        assert_eq!(
            tagged_hashes.media_hash_kind,
            MediaHashKind::JpegPayloadSha256
        );
        assert_ne!(bare_hashes.file_sha256, tagged_hashes.file_sha256);
        assert_eq!(
            bare_hashes.media_payload_hash,
            tagged_hashes.media_payload_hash
        );
        assert_eq!(bare_hashes.media_payload_hash, bare_hashes.file_sha256);
        // Cross-language vector shared with android/tests/MoverApiTest.java
        assert_eq!(
            tagged_hashes.media_payload_hash,
            "4dbb2d6b3721cf449ca6ddfc3c064e5ce197ebc5bc2dd0e7ae10d9f71b8b86e8"
        );
    }

    #[test]
    fn jpeg_chunked_streaming_matches_single_buffer() {
        let app1 = make_segment(0xE1, b"Exif\0\0some-exif-bytes");
        let jpeg = synthetic_jpeg(&[&app1]);
        let whole = FileHashBundle::compute_from_bytes(&jpeg);

        // Feed 1 byte at a time to stress every boundary transition.
        let mut stream = FileStreamHasher::new();
        for &byte in &jpeg {
            stream.update(&[byte]);
        }
        assert_eq!(stream.finish(), whole);
    }

    #[test]
    fn pixel_bitstream_change_alters_media_payload_hash() {
        let mut original = synthetic_jpeg(&[]);
        let orig_hashes = FileHashBundle::compute_from_bytes(&original);
        // Flip one byte inside the entropy-coded scan before EOI.
        let idx = original.len() - 3;
        original[idx] ^= 0x01;
        let altered_hashes = FileHashBundle::compute_from_bytes(&original);
        assert_ne!(
            orig_hashes.media_payload_hash,
            altered_hashes.media_payload_hash
        );
    }

    #[test]
    fn non_jpeg_and_truncated_jpeg_fall_back_to_full_file_sha256() {
        let png_like = b"\x89PNG\r\n\x1a\nnot-a-jpeg";
        let png_hashes = FileHashBundle::compute_from_bytes(png_like);
        assert_eq!(png_hashes.media_hash_kind, MediaHashKind::FullFileSha256);
        assert_eq!(png_hashes.media_payload_hash, png_hashes.file_sha256);

        let truncated = &[0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x12, 0x34];
        let trunc_hashes = FileHashBundle::compute_from_bytes(truncated);
        assert_eq!(trunc_hashes.media_hash_kind, MediaHashKind::FullFileSha256);
        assert_eq!(trunc_hashes.media_payload_hash, trunc_hashes.file_sha256);
    }
}
