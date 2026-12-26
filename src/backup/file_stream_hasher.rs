use super::FileHashBundle;
use super::MediaHashKind;
use sha2::Digest;
use sha2::Sha256;

/// Incremental single-pass hasher computing both raw `file_sha256` and tag-resilient
/// `media_payload_hash` (JPEG compressed bitstream with `APP0`–`APP15` and `COM` skipped).
///
/// Must stay byte-for-byte compatible with Android `MediaPayloadHash.java`.
pub struct FileStreamHasher {
    raw_hasher: Sha256,
    jpeg_hasher: Sha256,
    state: ParseState,
    saw_sos: bool,
    saw_eoi: bool,
    size_bytes: u64,
}

impl std::fmt::Debug for FileStreamHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileStreamHasher")
            .field("state", &self.state)
            .field("saw_sos", &self.saw_sos)
            .field("saw_eoi", &self.saw_eoi)
            .field("size_bytes", &self.size_bytes)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug)]
enum ParseState {
    ExpectSoi0,
    ExpectSoi1,
    ExpectMarkerPrefix,
    ExpectMarkerCode,
    ReadLengthHi {
        marker: u8,
        keep: bool,
        is_sos: bool,
    },
    ReadLengthLo {
        marker: u8,
        keep: bool,
        is_sos: bool,
        hi: u8,
    },
    SegmentBody {
        remaining: usize,
        keep: bool,
        enter_scan_after: bool,
    },
    InEntropyScan,
    InEntropyScanSawFf,
    Done,
    Invalid,
}

impl Default for FileStreamHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl FileStreamHasher {
    /// Start a new single-pass stream hasher.
    #[must_use]
    pub fn new() -> Self {
        Self {
            raw_hasher: Sha256::new(),
            jpeg_hasher: Sha256::new(),
            state: ParseState::ExpectSoi0,
            saw_sos: false,
            saw_eoi: false,
            size_bytes: 0,
        }
    }

    /// Feed the next chunk of raw file bytes into both the raw and JPEG payload hashers.
    pub fn update(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.raw_hasher.update(bytes);
        self.size_bytes = self
            .size_bytes
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        self.update_jpeg(bytes);
    }

    /// Finalize both digests into a [`FileHashBundle`].
    #[must_use]
    pub fn finish(self) -> FileHashBundle {
        let file_sha256 = format!("{:x}", self.raw_hasher.finalize());
        let (media_payload_hash, media_hash_kind) =
            if self.saw_sos && self.saw_eoi && matches!(self.state, ParseState::Done) {
                (
                    format!("{:x}", self.jpeg_hasher.finalize()),
                    MediaHashKind::JpegPayloadSha256,
                )
            } else {
                (file_sha256.clone(), MediaHashKind::FullFileSha256)
            };
        FileHashBundle {
            file_sha256,
            media_payload_hash,
            size_bytes: self.size_bytes,
            media_hash_kind,
        }
    }

    fn update_jpeg(&mut self, bytes: &[u8]) {
        let mut idx = 0;
        while idx < bytes.len() {
            match self.state {
                ParseState::Invalid | ParseState::Done => return,
                ParseState::SegmentBody {
                    remaining,
                    keep,
                    enter_scan_after,
                } => {
                    let take = remaining.min(bytes.len() - idx);
                    if keep && take > 0 {
                        self.jpeg_hasher.update(&bytes[idx..idx + take]);
                    }
                    idx += take;
                    let left = remaining - take;
                    if left == 0 {
                        self.state = if enter_scan_after {
                            ParseState::InEntropyScan
                        } else {
                            ParseState::ExpectMarkerPrefix
                        };
                    } else {
                        self.state = ParseState::SegmentBody {
                            remaining: left,
                            keep,
                            enter_scan_after,
                        };
                    }
                }
                ParseState::InEntropyScan => {
                    let rest = &bytes[idx..];
                    if let Some(rel_ff) = rest.iter().position(|&b| b == 0xFF) {
                        if rel_ff > 0 {
                            self.jpeg_hasher.update(&rest[..rel_ff]);
                        }
                        idx += rel_ff + 1;
                        self.state = ParseState::InEntropyScanSawFf;
                    } else {
                        self.jpeg_hasher.update(rest);
                        return;
                    }
                }
                _ => {
                    let byte = bytes[idx];
                    idx += 1;
                    self.step_byte(byte);
                }
            }
        }
    }

    fn step_byte(&mut self, byte: u8) {
        match self.state {
            ParseState::ExpectSoi0 => {
                self.state = if byte == 0xFF {
                    ParseState::ExpectSoi1
                } else {
                    ParseState::Invalid
                };
            }
            ParseState::ExpectSoi1 => {
                if byte == 0xD8 {
                    self.jpeg_hasher.update([0xFF, 0xD8]);
                    self.state = ParseState::ExpectMarkerPrefix;
                } else {
                    self.state = ParseState::Invalid;
                }
            }
            ParseState::ExpectMarkerPrefix => {
                self.state = if byte == 0xFF {
                    ParseState::ExpectMarkerCode
                } else {
                    ParseState::Invalid
                };
            }
            ParseState::ExpectMarkerCode => {
                if byte == 0xFF {
                    return;
                }
                self.handle_marker(byte);
            }
            ParseState::ReadLengthHi {
                marker,
                keep,
                is_sos,
            } => {
                self.state = ParseState::ReadLengthLo {
                    marker,
                    keep,
                    is_sos,
                    hi: byte,
                };
            }
            ParseState::ReadLengthLo {
                marker,
                keep,
                is_sos,
                hi,
            } => {
                let segment_len = usize::from(u16::from_be_bytes([hi, byte]));
                if segment_len < 2 {
                    self.state = ParseState::Invalid;
                    return;
                }
                if keep {
                    self.jpeg_hasher.update([0xFF, marker, hi, byte]);
                }
                let payload_len = segment_len - 2;
                if payload_len == 0 {
                    self.state = if is_sos {
                        ParseState::InEntropyScan
                    } else {
                        ParseState::ExpectMarkerPrefix
                    };
                } else {
                    self.state = ParseState::SegmentBody {
                        remaining: payload_len,
                        keep,
                        enter_scan_after: is_sos,
                    };
                }
            }
            ParseState::InEntropyScanSawFf => match byte {
                0x00 => {
                    self.jpeg_hasher.update([0xFF, 0x00]);
                    self.state = ParseState::InEntropyScan;
                }
                0xFF => {}
                0xD0..=0xD7 => {
                    self.jpeg_hasher.update([0xFF, byte]);
                    self.state = ParseState::InEntropyScan;
                }
                marker => {
                    self.handle_marker(marker);
                }
            },
            ParseState::SegmentBody { .. }
            | ParseState::InEntropyScan
            | ParseState::Done
            | ParseState::Invalid => {}
        }
    }

    fn handle_marker(&mut self, marker: u8) {
        match marker {
            0x00 | 0xD8 => {
                self.state = ParseState::Invalid;
            }
            0xD9 => {
                self.jpeg_hasher.update([0xFF, 0xD9]);
                self.saw_eoi = true;
                self.state = ParseState::Done;
            }
            0x01 | 0xD0..=0xD7 => {
                self.jpeg_hasher.update([0xFF, marker]);
                self.state = ParseState::ExpectMarkerPrefix;
            }
            0xDA => {
                self.saw_sos = true;
                self.state = ParseState::ReadLengthHi {
                    marker,
                    keep: true,
                    is_sos: true,
                };
            }
            0xE0..=0xEF | 0xFE => {
                self.state = ParseState::ReadLengthHi {
                    marker,
                    keep: false,
                    is_sos: false,
                };
            }
            _ => {
                self.state = ParseState::ReadLengthHi {
                    marker,
                    keep: true,
                    is_sos: false,
                };
            }
        }
    }
}
