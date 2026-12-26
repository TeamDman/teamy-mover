use facet::Facet;

/// Algorithm used to compute `media_payload_hash` for a file.
#[derive(Clone, Copy, Debug, Eq, Facet, PartialEq)]
#[facet(rename_all = "kebab-case")]
#[repr(u8)]
pub enum MediaHashKind {
    /// JPEG bitstream hashed from `SOI` through `EOI` with mutable metadata segments
    /// (`APP0`–`APP15` and `COM`) excluded so EXIF/XMP/IPTC tagging preserves identity.
    JpegPayloadSha256,
    /// Full raw file `SHA-256` used for non-JPEG formats or malformed/non-standard JPEGs.
    FullFileSha256,
}
