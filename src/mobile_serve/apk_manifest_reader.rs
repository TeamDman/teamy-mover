use super::ApkVersionInfo;
use flate2::read::DeflateDecoder;
use std::fs::File;
use std::io::BufReader;
use std::io::Cursor;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::path::Path;

const ZIP_EOCD_SIGNATURE: u32 = 0x0605_4b50;
const ZIP64_EOCD_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
const ZIP64_EOCD_SIGNATURE: u32 = 0x0606_4b50;
const ZIP_CENTRAL_DIR_SIGNATURE: u32 = 0x0201_4b50;
const ZIP_LOCAL_HEADER_SIGNATURE: u32 = 0x0403_4b50;
const ZIP_METHOD_STORED: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;
const ZIP_FLAG_ENCRYPTED: u16 = 0x0001;
const ZIP64_EXTRA_HEADER_ID: u16 = 0x0001;

const MAX_EOCD_SCAN_BYTES: u64 = 22 + 65_535;
const MAX_CENTRAL_DIR_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CENTRAL_DIR_ENTRIES: u64 = 65_536;
const MAX_MANIFEST_UNCOMPRESSED_BYTES: usize = 2 * 1024 * 1024;
const MAX_MANIFEST_COMPRESSED_BYTES: u64 = 2 * 1024 * 1024 + 4096;
const MANIFEST_ENTRY_NAME: &[u8] = b"AndroidManifest.xml";

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

const STRING_POOL_UTF8_FLAG: u32 = 0x0000_0100;
const MAX_DECODED_STRING_LEN: usize = 4096;

const ANDROID_NAMESPACE: &str = "http://schemas.android.com/apk/res/android";
const ATTR_VERSION_CODE: u32 = 0x0101_021b;
const ATTR_VERSION_NAME: u32 = 0x0101_021c;
const ATTR_VERSION_CODE_MAJOR: u32 = 0x0101_0576;

const RES_VALUE_TYPE_NULL: u8 = 0x00;
const RES_VALUE_TYPE_STRING: u8 = 0x03;
const RES_VALUE_TYPE_FLOAT: u8 = 0x04;
const RES_VALUE_TYPE_INT_DEC: u8 = 0x10;
const RES_VALUE_TYPE_INT_HEX: u8 = 0x11;

/// Extract Android package and version metadata from an `.apk` file on disk.
///
/// Reads only the ZIP central directory and bounded `AndroidManifest.xml` payload (`<= 2 MiB`
/// decompressed). Returns `None` on missing, unreadable, malformed, oversized, or non-APK files
/// without ever panicking or failing directory listings.
#[must_use]
pub fn extract_apk_version_from_path(path: &Path) -> Option<ApkVersionInfo> {
    let file = File::open(path).ok()?;
    let file_len = file.metadata().ok()?.len();
    let mut reader = BufReader::new(file);
    extract_apk_version_from_reader(&mut reader, file_len)
}

/// Extract Android package and version metadata from an in-memory `.apk` archive byte slice.
#[must_use]
pub fn extract_apk_version_from_bytes(bytes: &[u8]) -> Option<ApkVersionInfo> {
    let file_len = u64::try_from(bytes.len()).ok()?;
    let mut cursor = Cursor::new(bytes);
    extract_apk_version_from_reader(&mut cursor, file_len)
}

fn extract_apk_version_from_reader<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Option<ApkVersionInfo> {
    let manifest_bytes = read_manifest_from_zip(reader, file_len)?;
    parse_axml_manifest(&manifest_bytes)
}

fn read_manifest_from_zip<R: Read + Seek>(reader: &mut R, file_len: u64) -> Option<Vec<u8>> {
    let (cd_offset, cd_size, total_entries) = locate_central_directory(reader, file_len)?;
    let (method, compressed_size, uncompressed_size, local_header_offset) =
        find_manifest_entry(reader, cd_offset, cd_size, total_entries)?;

    if method != ZIP_METHOD_STORED && method != ZIP_METHOD_DEFLATE {
        return None;
    }
    if compressed_size > MAX_MANIFEST_COMPRESSED_BYTES {
        return None;
    }
    if uncompressed_size > u64::try_from(MAX_MANIFEST_UNCOMPRESSED_BYTES).ok()? {
        return None;
    }
    if local_header_offset.checked_add(30)? > file_len {
        return None;
    }

    reader.seek(SeekFrom::Start(local_header_offset)).ok()?;
    let mut local_header = [0_u8; 30];
    reader.read_exact(&mut local_header).ok()?;
    if read_u32_le(&local_header, 0)? != ZIP_LOCAL_HEADER_SIGNATURE {
        return None;
    }
    let local_name_len = u64::from(read_u16_le(&local_header, 26)?);
    let local_extra_len = u64::from(read_u16_le(&local_header, 28)?);
    let data_offset = local_header_offset
        .checked_add(30)?
        .checked_add(local_name_len)?
        .checked_add(local_extra_len)?;
    if data_offset.checked_add(compressed_size)? > file_len {
        return None;
    }

    reader.seek(SeekFrom::Start(data_offset)).ok()?;
    let compressed_len = usize::try_from(compressed_size).ok()?;
    let mut compressed = vec![0_u8; compressed_len];
    reader.read_exact(&mut compressed).ok()?;

    if method == ZIP_METHOD_STORED {
        if compressed.len() > MAX_MANIFEST_UNCOMPRESSED_BYTES {
            return None;
        }
        return Some(compressed);
    }

    let limit = u64::try_from(MAX_MANIFEST_UNCOMPRESSED_BYTES).ok()?;
    let mut decoder = DeflateDecoder::new(compressed.as_slice()).take(limit.checked_add(1)?);
    let initial_cap = usize::try_from(uncompressed_size)
        .unwrap_or(0)
        .min(64 * 1024);
    let mut decompressed = Vec::with_capacity(initial_cap);
    decoder.read_to_end(&mut decompressed).ok()?;
    if decompressed.len() > MAX_MANIFEST_UNCOMPRESSED_BYTES {
        return None;
    }
    Some(decompressed)
}

fn locate_central_directory<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Option<(u64, u64, u64)> {
    if file_len < 22 {
        return None;
    }
    let tail_len = file_len.min(MAX_EOCD_SCAN_BYTES);
    let tail_start = file_len.checked_sub(tail_len)?;
    reader.seek(SeekFrom::Start(tail_start)).ok()?;

    let mut tail = vec![0_u8; usize::try_from(tail_len).ok()?];
    reader.read_exact(&mut tail).ok()?;

    let mut eocd_pos = None;
    let max_start = tail.len().checked_sub(22)?;
    for idx in (0..=max_start).rev() {
        if read_u32_le(&tail, idx)? == ZIP_EOCD_SIGNATURE {
            let comment_len = usize::from(read_u16_le(&tail, idx.checked_add(20)?)?);
            if idx.checked_add(22)?.checked_add(comment_len)? == tail.len() {
                eocd_pos = Some(idx);
                break;
            }
        }
    }
    let pos = eocd_pos?;

    let disk_num = read_u16_le(&tail, pos.checked_add(4)?)?;
    let cd_disk = read_u16_le(&tail, pos.checked_add(6)?)?;
    let total_entries_16 = read_u16_le(&tail, pos.checked_add(10)?)?;
    let cd_size_32 = read_u32_le(&tail, pos.checked_add(12)?)?;
    let cd_offset_32 = read_u32_le(&tail, pos.checked_add(16)?)?;

    let needs_zip64 = disk_num == u16::MAX
        || cd_disk == u16::MAX
        || total_entries_16 == u16::MAX
        || cd_size_32 == u32::MAX
        || cd_offset_32 == u32::MAX;

    let (cd_offset, cd_size, total_entries) = if needs_zip64 {
        let eocd_file_offset = tail_start.checked_add(u64::try_from(pos).ok()?)?;
        read_zip64_central_directory(reader, eocd_file_offset, file_len)?
    } else {
        if disk_num != 0 || cd_disk != 0 {
            return None;
        }
        (
            u64::from(cd_offset_32),
            u64::from(cd_size_32),
            u64::from(total_entries_16),
        )
    };

    if cd_size > MAX_CENTRAL_DIR_BYTES || cd_offset.checked_add(cd_size)? > file_len {
        return None;
    }
    Some((cd_offset, cd_size, total_entries))
}

fn read_zip64_central_directory<R: Read + Seek>(
    reader: &mut R,
    eocd_file_offset: u64,
    file_len: u64,
) -> Option<(u64, u64, u64)> {
    let locator_offset = eocd_file_offset.checked_sub(20)?;
    reader.seek(SeekFrom::Start(locator_offset)).ok()?;
    let mut locator = [0_u8; 20];
    reader.read_exact(&mut locator).ok()?;
    if read_u32_le(&locator, 0)? != ZIP64_EOCD_LOCATOR_SIGNATURE {
        return None;
    }
    let zip64_eocd_offset = read_u64_le(&locator, 8)?;
    if zip64_eocd_offset.checked_add(56)? > file_len {
        return None;
    }
    reader.seek(SeekFrom::Start(zip64_eocd_offset)).ok()?;
    let mut eocd64 = [0_u8; 56];
    reader.read_exact(&mut eocd64).ok()?;
    if read_u32_le(&eocd64, 0)? != ZIP64_EOCD_SIGNATURE {
        return None;
    }
    let disk_num = read_u32_le(&eocd64, 16)?;
    let cd_disk = read_u32_le(&eocd64, 20)?;
    if disk_num != 0 || cd_disk != 0 {
        return None;
    }
    let total_entries = read_u64_le(&eocd64, 32)?;
    let cd_size = read_u64_le(&eocd64, 40)?;
    let cd_offset = read_u64_le(&eocd64, 48)?;
    Some((cd_offset, cd_size, total_entries))
}

fn find_manifest_entry<R: Read + Seek>(
    reader: &mut R,
    cd_offset: u64,
    cd_size: u64,
    total_entries: u64,
) -> Option<(u16, u64, u64, u64)> {
    reader.seek(SeekFrom::Start(cd_offset)).ok()?;
    let mut remaining = cd_size;
    let max_entries = total_entries.min(MAX_CENTRAL_DIR_ENTRIES);

    for _ in 0..max_entries {
        if remaining < 46 {
            break;
        }
        let mut header = [0_u8; 46];
        reader.read_exact(&mut header).ok()?;
        if read_u32_le(&header, 0)? != ZIP_CENTRAL_DIR_SIGNATURE {
            return None;
        }
        let flags = read_u16_le(&header, 8)?;
        let method = read_u16_le(&header, 10)?;
        let compressed_32 = read_u32_le(&header, 20)?;
        let uncompressed_32 = read_u32_le(&header, 24)?;
        let name_len = read_u16_le(&header, 28)?;
        let extra_len = read_u16_le(&header, 30)?;
        let comment_len = read_u16_le(&header, 32)?;
        let local_offset_32 = read_u32_le(&header, 42)?;

        let variable_bytes = u64::from(name_len)
            .checked_add(u64::from(extra_len))?
            .checked_add(u64::from(comment_len))?;
        let entry_bytes = 46_u64.checked_add(variable_bytes)?;
        if entry_bytes > remaining {
            return None;
        }
        remaining = remaining.checked_sub(entry_bytes)?;

        if usize::from(name_len) == MANIFEST_ENTRY_NAME.len() {
            let mut name_buf = [0_u8; 19];
            reader.read_exact(&mut name_buf).ok()?;
            if name_buf == *MANIFEST_ENTRY_NAME {
                if (flags & ZIP_FLAG_ENCRYPTED) != 0 {
                    return None;
                }
                let mut extra = vec![0_u8; usize::from(extra_len)];
                reader.read_exact(&mut extra).ok()?;
                let (compressed, uncompressed, local_offset) =
                    resolve_entry_sizes(compressed_32, uncompressed_32, local_offset_32, &extra)?;
                return Some((method, compressed, uncompressed, local_offset));
            }
            let skip = i64::from(u32::from(extra_len) + u32::from(comment_len));
            reader.seek(SeekFrom::Current(skip)).ok()?;
        } else {
            let skip = i64::try_from(variable_bytes).ok()?;
            reader.seek(SeekFrom::Current(skip)).ok()?;
        }
    }
    None
}

fn resolve_entry_sizes(
    compressed_32: u32,
    uncompressed_32: u32,
    local_offset_32: u32,
    extra: &[u8],
) -> Option<(u64, u64, u64)> {
    let mut compressed = u64::from(compressed_32);
    let mut uncompressed = u64::from(uncompressed_32);
    let mut local_offset = u64::from(local_offset_32);

    if compressed_32 != u32::MAX && uncompressed_32 != u32::MAX && local_offset_32 != u32::MAX {
        return Some((compressed, uncompressed, local_offset));
    }

    let mut pos = 0_usize;
    while let Some(header_end) = pos.checked_add(4) {
        if header_end > extra.len() {
            break;
        }
        let field_id = read_u16_le(extra, pos)?;
        let field_len = usize::from(read_u16_le(extra, pos.checked_add(2)?)?);
        let body_end = header_end.checked_add(field_len)?;
        let body = extra.get(header_end..body_end)?;
        if field_id == ZIP64_EXTRA_HEADER_ID {
            let mut cursor = 0_usize;
            if uncompressed_32 == u32::MAX {
                uncompressed = read_u64_le(body, cursor)?;
                cursor = cursor.checked_add(8)?;
            }
            if compressed_32 == u32::MAX {
                compressed = read_u64_le(body, cursor)?;
                cursor = cursor.checked_add(8)?;
            }
            if local_offset_32 == u32::MAX {
                local_offset = read_u64_le(body, cursor)?;
            }
            return Some((compressed, uncompressed, local_offset));
        }
        pos = body_end;
    }
    None
}

/// Parse an Android binary XML (`AXML`) `AndroidManifest.xml` payload and extract `package`,
/// `android:versionName`, and `android:versionCode` (including optional `android:versionCodeMajor`).
#[must_use]
pub fn parse_axml_manifest(bytes: &[u8]) -> Option<ApkVersionInfo> {
    if bytes.len() < 8 || bytes.len() > MAX_MANIFEST_UNCOMPRESSED_BYTES {
        return None;
    }
    let root_type = read_u16_le(bytes, 0)?;
    let root_header_size = usize::from(read_u16_le(bytes, 2)?);
    let root_size = usize::try_from(read_u32_le(bytes, 4)?).ok()?;
    if root_type != RES_XML_TYPE
        || root_header_size < 8
        || root_size < root_header_size
        || root_size > bytes.len()
    {
        return None;
    }

    let mut string_pool_chunk: Option<&[u8]> = None;
    let mut resource_map_body: Option<&[u8]> = None;
    let mut depth = 0_u32;
    let mut pos = root_header_size;

    while let Some(header_end) = pos.checked_add(8) {
        if header_end > root_size {
            break;
        }
        let chunk_type = read_u16_le(bytes, pos)?;
        let chunk_header_size = usize::from(read_u16_le(bytes, pos.checked_add(2)?)?);
        let chunk_size = usize::try_from(read_u32_le(bytes, pos.checked_add(4)?)?).ok()?;
        if chunk_header_size < 8 || chunk_size < chunk_header_size {
            return None;
        }
        let chunk_end = pos.checked_add(chunk_size)?;
        if chunk_end > root_size {
            return None;
        }
        let chunk = bytes.get(pos..chunk_end)?;

        match chunk_type {
            RES_STRING_POOL_TYPE if string_pool_chunk.is_none() => {
                if chunk_header_size < 28 {
                    return None;
                }
                string_pool_chunk = Some(chunk);
            }
            RES_XML_RESOURCE_MAP_TYPE if resource_map_body.is_none() => {
                resource_map_body = chunk.get(chunk_header_size..);
            }
            RES_XML_START_ELEMENT_TYPE => {
                if depth == 0
                    && let Some(pool) = string_pool_chunk
                    && let Some(info) = parse_manifest_start_element(
                        chunk,
                        chunk_header_size,
                        pool,
                        resource_map_body,
                    )
                {
                    return (!info.is_empty()).then_some(info);
                }
                depth = depth.saturating_add(1);
            }
            RES_XML_END_ELEMENT_TYPE => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }

        pos = chunk_end;
    }

    None
}

fn parse_manifest_start_element(
    chunk: &[u8],
    header_size: usize,
    string_pool: &[u8],
    resource_map_body: Option<&[u8]>,
) -> Option<ApkVersionInfo> {
    if header_size < 16 {
        return None;
    }
    let ext = chunk.get(header_size..)?;
    if ext.len() < 20 {
        return None;
    }
    let elem_ns = read_i32_le(ext, 0)?;
    let elem_name_idx = read_i32_le(ext, 4)?;
    let elem_name = read_string_pool_entry(string_pool, elem_name_idx)?;
    if elem_ns >= 0 || elem_name != "manifest" {
        return None;
    }

    let attr_start = usize::from(read_u16_le(ext, 8)?);
    let attr_size = usize::from(read_u16_le(ext, 10)?);
    let attr_count = usize::from(read_u16_le(ext, 12)?);
    if attr_start < 20 || attr_size < 20 {
        return None;
    }

    let mut package_name = None;
    let mut version_name = None;
    let mut version_code_minor = None;
    let mut version_code_major = None;

    for idx in 0..attr_count {
        let attr_offset = attr_start.checked_add(idx.checked_mul(attr_size)?)?;
        let attr_end = attr_offset.checked_add(attr_size)?;
        let attr = ext.get(attr_offset..attr_end)?;

        let ns_idx = read_i32_le(attr, 0)?;
        let name_idx = read_i32_le(attr, 4)?;
        let raw_value_idx = read_i32_le(attr, 8)?;
        let data_type = *attr.get(15)?;
        let data = read_u32_le(attr, 16)?;

        let res_id = resource_map_body.and_then(|map| lookup_resource_id(map, name_idx));
        let attr_name = read_string_pool_entry(string_pool, name_idx);
        let is_android_ns = ns_idx >= 0
            && read_string_pool_entry(string_pool, ns_idx).as_deref() == Some(ANDROID_NAMESPACE);

        if res_id == Some(ATTR_VERSION_CODE)
            || (is_android_ns && attr_name.as_deref() == Some("versionCode"))
        {
            if let Some(code) =
                extract_version_code_part(string_pool, raw_value_idx, data_type, data)
            {
                version_code_minor = Some(code);
            }
        } else if res_id == Some(ATTR_VERSION_CODE_MAJOR)
            || (is_android_ns && attr_name.as_deref() == Some("versionCodeMajor"))
        {
            if let Some(major) =
                extract_version_code_part(string_pool, raw_value_idx, data_type, data)
            {
                version_code_major = Some(major);
            }
        } else if res_id == Some(ATTR_VERSION_NAME)
            || (is_android_ns && attr_name.as_deref() == Some("versionName"))
        {
            if let Some(name) =
                extract_version_name_value(string_pool, raw_value_idx, data_type, data)
            {
                version_name = Some(name);
            }
        } else if ns_idx < 0
            && attr_name.as_deref() == Some("package")
            && let Some(pkg) = extract_string_attr(string_pool, raw_value_idx, data_type, data)
        {
            package_name = Some(pkg);
        }
    }

    let version_code = match (version_code_major, version_code_minor) {
        (Some(major), Some(minor)) => Some((u64::from(major) << 32) | u64::from(minor)),
        (None, Some(minor)) => Some(u64::from(minor)),
        (Some(major), None) if major > 0 => Some(u64::from(major) << 32),
        _ => None,
    };

    Some(ApkVersionInfo {
        package_name,
        version_name,
        version_code,
    })
}

fn extract_version_code_part(
    string_pool: &[u8],
    raw_value_idx: i32,
    data_type: u8,
    data: u32,
) -> Option<u32> {
    match data_type {
        RES_VALUE_TYPE_INT_DEC | RES_VALUE_TYPE_INT_HEX => Some(data),
        RES_VALUE_TYPE_STRING => {
            let idx = i32::try_from(data).ok()?;
            read_string_pool_entry(string_pool, idx)?
                .trim()
                .parse::<u32>()
                .ok()
        }
        RES_VALUE_TYPE_NULL => read_string_pool_entry(string_pool, raw_value_idx)?
            .trim()
            .parse::<u32>()
            .ok(),
        _ => None,
    }
}

fn extract_version_name_value(
    string_pool: &[u8],
    raw_value_idx: i32,
    data_type: u8,
    data: u32,
) -> Option<String> {
    let raw_non_empty = read_string_pool_entry(string_pool, raw_value_idx)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    match data_type {
        RES_VALUE_TYPE_STRING => {
            let from_data = i32::try_from(data)
                .ok()
                .and_then(|idx| read_string_pool_entry(string_pool, idx))
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            from_data.or(raw_non_empty)
        }
        RES_VALUE_TYPE_INT_DEC => {
            raw_non_empty.or_else(|| Some(i32::from_ne_bytes(data.to_ne_bytes()).to_string()))
        }
        RES_VALUE_TYPE_INT_HEX => raw_non_empty.or_else(|| Some(format!("0x{data:x}"))),
        RES_VALUE_TYPE_FLOAT => raw_non_empty.or_else(|| Some(f32::from_bits(data).to_string())),
        RES_VALUE_TYPE_NULL => raw_non_empty,
        _ => None,
    }
}

fn extract_string_attr(
    string_pool: &[u8],
    raw_value_idx: i32,
    data_type: u8,
    data: u32,
) -> Option<String> {
    if data_type == RES_VALUE_TYPE_STRING
        && let Ok(idx) = i32::try_from(data)
        && let Some(value) = read_string_pool_entry(string_pool, idx)
    {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    read_string_pool_entry(string_pool, raw_value_idx)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn lookup_resource_id(resource_map_body: &[u8], index: i32) -> Option<u32> {
    let idx = usize::try_from(index).ok()?;
    let byte_offset = idx.checked_mul(4)?;
    read_u32_le(resource_map_body, byte_offset)
}

fn read_string_pool_entry(chunk: &[u8], index: i32) -> Option<String> {
    let idx = usize::try_from(index).ok()?;
    let header_size = usize::from(read_u16_le(chunk, 2)?);
    if header_size < 28 {
        return None;
    }
    let string_count = usize::try_from(read_u32_le(chunk, 8)?).ok()?;
    if idx >= string_count {
        return None;
    }
    let flags = read_u32_le(chunk, 16)?;
    let strings_start = usize::try_from(read_u32_le(chunk, 20)?).ok()?;

    let offset_pos = header_size.checked_add(idx.checked_mul(4)?)?;
    let rel_offset = usize::try_from(read_u32_le(chunk, offset_pos)?).ok()?;
    let str_pos = strings_start.checked_add(rel_offset)?;
    let data = chunk.get(str_pos..)?;

    if (flags & STRING_POOL_UTF8_FLAG) != 0 {
        let (_utf16_len, after_utf16) = decode_utf8_pool_len(data)?;
        let (byte_len, content_start) = decode_utf8_pool_len(data.get(after_utf16..)?)?;
        if byte_len > MAX_DECODED_STRING_LEN {
            return None;
        }
        let raw_start = after_utf16.checked_add(content_start)?;
        let raw_end = raw_start.checked_add(byte_len)?;
        let raw = data.get(raw_start..raw_end)?;
        Some(String::from_utf8_lossy(raw).into_owned())
    } else {
        let (unit_len, content_start) = decode_utf16_pool_len(data)?;
        if unit_len > MAX_DECODED_STRING_LEN {
            return None;
        }
        let byte_len = unit_len.checked_mul(2)?;
        let raw_end = content_start.checked_add(byte_len)?;
        let raw = data.get(content_start..raw_end)?;
        let mut units = Vec::with_capacity(unit_len);
        for &pair in raw.as_chunks::<2>().0 {
            units.push(u16::from_le_bytes(pair));
        }
        Some(String::from_utf16_lossy(&units))
    }
}

fn decode_utf8_pool_len(data: &[u8]) -> Option<(usize, usize)> {
    let b0 = *data.first()?;
    if (b0 & 0x80) != 0 {
        let b1 = *data.get(1)?;
        let len = (usize::from(b0 & 0x7f) << 8) | usize::from(b1);
        Some((len, 2))
    } else {
        Some((usize::from(b0), 1))
    }
}

fn decode_utf16_pool_len(data: &[u8]) -> Option<(usize, usize)> {
    let u0 = read_u16_le(data, 0)?;
    if (u0 & 0x8000) != 0 {
        let u1 = read_u16_le(data, 2)?;
        let len = (usize::from(u0 & 0x7fff) << 16) | usize::from(u1);
        Some((len, 4))
    } else {
        Some((usize::from(u0), 2))
    }
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_i32_le(bytes: &[u8], offset: usize) -> Option<i32> {
    let end = offset.checked_add(4)?;
    let slice: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(i32::from_le_bytes(slice))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

#[cfg(test)]
mod tests {
    use super::ANDROID_NAMESPACE;
    use super::ATTR_VERSION_CODE;
    use super::ATTR_VERSION_CODE_MAJOR;
    use super::ATTR_VERSION_NAME;
    use super::ApkVersionInfo;
    use super::MAX_MANIFEST_UNCOMPRESSED_BYTES;
    use super::RES_STRING_POOL_TYPE;
    use super::RES_VALUE_TYPE_FLOAT;
    use super::RES_VALUE_TYPE_INT_DEC;
    use super::RES_VALUE_TYPE_STRING;
    use super::RES_XML_RESOURCE_MAP_TYPE;
    use super::RES_XML_START_ELEMENT_TYPE;
    use super::RES_XML_TYPE;
    use super::STRING_POOL_UTF8_FLAG;
    use super::ZIP_CENTRAL_DIR_SIGNATURE;
    use super::ZIP_EOCD_SIGNATURE;
    use super::ZIP_LOCAL_HEADER_SIGNATURE;
    use super::ZIP_METHOD_DEFLATE;
    use super::ZIP_METHOD_STORED;
    use super::extract_apk_version_from_bytes;
    use super::extract_apk_version_from_path;
    use super::parse_axml_manifest;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;
    use tempfile::TempDir;

    fn encode_string_pool(strings: &[&str], utf8: bool) -> Vec<u8> {
        let mut offsets = Vec::with_capacity(strings.len());
        let mut data = Vec::new();
        for s in strings {
            offsets.push(u32::try_from(data.len()).expect("pool offset fits u32"));
            if utf8 {
                let utf16_len = s.encode_utf16().count();
                let byte_len = s.len();
                push_utf8_len(&mut data, utf16_len);
                push_utf8_len(&mut data, byte_len);
                data.extend_from_slice(s.as_bytes());
                data.push(0);
            } else {
                let units: Vec<u16> = s.encode_utf16().collect();
                push_utf16_len(&mut data, units.len());
                for unit in units {
                    data.extend_from_slice(&unit.to_le_bytes());
                }
                data.extend_from_slice(&0_u16.to_le_bytes());
            }
        }
        while !data.len().is_multiple_of(4) {
            data.push(0);
        }

        let header_size = 28_u16;
        let strings_start = u32::from(header_size) + u32::try_from(offsets.len() * 4).expect("fit");
        let chunk_size = strings_start + u32::try_from(data.len()).expect("fit");

        let mut chunk = Vec::with_capacity(usize::try_from(chunk_size).expect("fit"));
        chunk.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        chunk.extend_from_slice(&header_size.to_le_bytes());
        chunk.extend_from_slice(&chunk_size.to_le_bytes());
        chunk.extend_from_slice(
            &u32::try_from(strings.len())
                .expect("count fits")
                .to_le_bytes(),
        );
        chunk.extend_from_slice(&0_u32.to_le_bytes()); // styleCount
        let flags = if utf8 { STRING_POOL_UTF8_FLAG } else { 0 };
        chunk.extend_from_slice(&flags.to_le_bytes());
        chunk.extend_from_slice(&strings_start.to_le_bytes());
        chunk.extend_from_slice(&0_u32.to_le_bytes()); // stylesStart
        for offset in offsets {
            chunk.extend_from_slice(&offset.to_le_bytes());
        }
        chunk.extend_from_slice(&data);
        chunk
    }

    fn push_utf8_len(out: &mut Vec<u8>, len: usize) {
        if len >= 0x80 {
            let hi = u8::try_from((len >> 8) & 0x7f).expect("hi fits") | 0x80;
            let lo = u8::try_from(len & 0xff).expect("lo fits");
            out.push(hi);
            out.push(lo);
        } else {
            out.push(u8::try_from(len).expect("len fits"));
        }
    }

    fn push_utf16_len(out: &mut Vec<u8>, len: usize) {
        if len >= 0x8000 {
            let hi = u16::try_from((len >> 16) & 0x7fff).expect("hi fits") | 0x8000;
            let lo = u16::try_from(len & 0xffff).expect("lo fits");
            out.extend_from_slice(&hi.to_le_bytes());
            out.extend_from_slice(&lo.to_le_bytes());
        } else {
            out.extend_from_slice(&u16::try_from(len).expect("len fits").to_le_bytes());
        }
    }

    fn encode_resource_map(ids: &[u32]) -> Vec<u8> {
        let size = 8 + u32::try_from(ids.len() * 4).expect("fit");
        let mut out = Vec::with_capacity(usize::try_from(size).expect("fit"));
        out.extend_from_slice(&RES_XML_RESOURCE_MAP_TYPE.to_le_bytes());
        out.extend_from_slice(&8_u16.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        for id in ids {
            out.extend_from_slice(&id.to_le_bytes());
        }
        out
    }

    fn encode_start_element(name_idx: i32, attrs: &[(i32, i32, i32, u8, u32)]) -> Vec<u8> {
        let header_size = 16_u16;
        let attr_ext_len = 20 + attrs.len() * 20;
        let chunk_size = u32::from(header_size) + u32::try_from(attr_ext_len).expect("fit");
        let mut out = Vec::with_capacity(usize::try_from(chunk_size).expect("fit"));
        out.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&chunk_size.to_le_bytes());
        out.extend_from_slice(&2_u32.to_le_bytes()); // lineNumber
        out.extend_from_slice(&(-1_i32).to_le_bytes()); // comment

        out.extend_from_slice(&(-1_i32).to_le_bytes()); // elem ns
        out.extend_from_slice(&name_idx.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes()); // attrStart
        out.extend_from_slice(&20_u16.to_le_bytes()); // attrSize
        out.extend_from_slice(
            &u16::try_from(attrs.len())
                .expect("attr count fits")
                .to_le_bytes(),
        );
        out.extend_from_slice(&0_u16.to_le_bytes()); // idIndex
        out.extend_from_slice(&0_u16.to_le_bytes()); // classIndex
        out.extend_from_slice(&0_u16.to_le_bytes()); // styleIndex

        for &(ns, name, raw_val, data_type, data) in attrs {
            out.extend_from_slice(&ns.to_le_bytes());
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&raw_val.to_le_bytes());
            out.extend_from_slice(&8_u16.to_le_bytes()); // Res_value.size
            out.push(0); // res0
            out.push(data_type);
            out.extend_from_slice(&data.to_le_bytes());
        }
        out
    }

    fn wrap_xml_doc(chunks: &[&[u8]]) -> Vec<u8> {
        let body_len: usize = chunks.iter().map(|c| c.len()).sum();
        let total = 8 + u32::try_from(body_len).expect("fit");
        let mut doc = Vec::with_capacity(usize::try_from(total).expect("fit"));
        doc.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        doc.extend_from_slice(&8_u16.to_le_bytes());
        doc.extend_from_slice(&total.to_le_bytes());
        for chunk in chunks {
            doc.extend_from_slice(chunk);
        }
        doc
    }

    fn build_zip(
        entries: &[(&str, &[u8], bool)],
        use_data_descriptor: bool,
        comment: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central_dir = Vec::new();

        for &(name, raw_data, deflate) in entries {
            let local_offset = u32::try_from(out.len()).expect("offset fits");
            let (method, payload) = if deflate {
                let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(raw_data).expect("deflate write");
                (
                    ZIP_METHOD_DEFLATE,
                    encoder.finish().expect("deflate finish"),
                )
            } else {
                (ZIP_METHOD_STORED, raw_data.to_vec())
            };
            let comp_len = u32::try_from(payload.len()).expect("comp len fits");
            let uncomp_len = u32::try_from(raw_data.len()).expect("uncomp len fits");
            let flags: u16 = if use_data_descriptor { 0x0008 } else { 0 };
            let name_bytes = name.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).expect("name len fits");

            // Local file header
            out.extend_from_slice(&ZIP_LOCAL_HEADER_SIGNATURE.to_le_bytes());
            out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0_u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0_u32.to_le_bytes()); // crc32 (unused by reader)
            out.extend_from_slice(&(if use_data_descriptor { 0 } else { comp_len }).to_le_bytes());
            out.extend_from_slice(
                &(if use_data_descriptor { 0 } else { uncomp_len }).to_le_bytes(),
            );
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(&payload);

            // Central directory header
            central_dir.extend_from_slice(&ZIP_CENTRAL_DIR_SIGNATURE.to_le_bytes());
            central_dir.extend_from_slice(&20_u16.to_le_bytes()); // version made by
            central_dir.extend_from_slice(&20_u16.to_le_bytes()); // version needed
            central_dir.extend_from_slice(&flags.to_le_bytes());
            central_dir.extend_from_slice(&method.to_le_bytes());
            central_dir.extend_from_slice(&0_u16.to_le_bytes()); // mod time
            central_dir.extend_from_slice(&0_u16.to_le_bytes()); // mod date
            central_dir.extend_from_slice(&0_u32.to_le_bytes()); // crc32
            central_dir.extend_from_slice(&comp_len.to_le_bytes());
            central_dir.extend_from_slice(&uncomp_len.to_le_bytes());
            central_dir.extend_from_slice(&name_len.to_le_bytes());
            central_dir.extend_from_slice(&0_u16.to_le_bytes()); // extra len
            central_dir.extend_from_slice(&0_u16.to_le_bytes()); // comment len
            central_dir.extend_from_slice(&0_u16.to_le_bytes()); // disk start
            central_dir.extend_from_slice(&0_u16.to_le_bytes()); // internal attrs
            central_dir.extend_from_slice(&0_u32.to_le_bytes()); // external attrs
            central_dir.extend_from_slice(&local_offset.to_le_bytes());
            central_dir.extend_from_slice(name_bytes);
        }

        let cd_offset = u32::try_from(out.len()).expect("cd offset fits");
        let cd_size = u32::try_from(central_dir.len()).expect("cd size fits");
        out.extend_from_slice(&central_dir);

        let entry_count = u16::try_from(entries.len()).expect("entry count fits");
        out.extend_from_slice(&ZIP_EOCD_SIGNATURE.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // disk
        out.extend_from_slice(&0_u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&entry_count.to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(
            &u16::try_from(comment.len())
                .expect("comment fits")
                .to_le_bytes(),
        );
        out.extend_from_slice(comment);
        out
    }

    #[test]
    fn extracts_stored_utf8_axml_manifest() {
        let strings = [
            "versionCode",
            "versionName",
            ANDROID_NAMESPACE,
            "manifest",
            "package",
            "app.teamy.mover",
            "0.3.3",
        ];
        let pool = encode_string_pool(&strings, true);
        let res_map = encode_resource_map(&[ATTR_VERSION_CODE, ATTR_VERSION_NAME]);
        let start = encode_start_element(
            3,
            &[
                (2, 0, -1, RES_VALUE_TYPE_INT_DEC, 7),
                (2, 1, 6, RES_VALUE_TYPE_STRING, 6),
                (-1, 4, 5, RES_VALUE_TYPE_STRING, 5),
            ],
        );
        let manifest = wrap_xml_doc(&[&pool, &res_map, &start]);
        let apk = build_zip(
            &[
                ("classes.dex", b"dex-placeholder", false),
                ("AndroidManifest.xml", &manifest, false),
            ],
            false,
            b"signed-by-test",
        );

        let extracted = extract_apk_version_from_bytes(&apk).expect("expected apk version");
        assert_eq!(
            extracted,
            ApkVersionInfo {
                package_name: Some("app.teamy.mover".to_owned()),
                version_name: Some("0.3.3".to_owned()),
                version_code: Some(7),
            }
        );
        assert_eq!(extracted.display_badge().as_deref(), Some("v0.3.3 (7)"));
    }

    #[test]
    fn extracts_deflated_utf16le_axml_with_64bit_version_code_major_and_data_descriptor() {
        let strings = [
            "versionCode",
            "versionName",
            "versionCodeMajor",
            ANDROID_NAMESPACE,
            "manifest",
            "package",
            "com.example.game",
            "0.30",
        ];
        let pool = encode_string_pool(&strings, false);
        let res_map = encode_resource_map(&[
            ATTR_VERSION_CODE,
            ATTR_VERSION_NAME,
            ATTR_VERSION_CODE_MAJOR,
        ]);
        let start = encode_start_element(
            4,
            &[
                (3, 0, -1, RES_VALUE_TYPE_INT_DEC, 30),
                (3, 2, -1, RES_VALUE_TYPE_INT_DEC, 2),
                (3, 1, 7, RES_VALUE_TYPE_STRING, 7),
                (-1, 5, 6, RES_VALUE_TYPE_STRING, 6),
            ],
        );
        let manifest = wrap_xml_doc(&[&pool, &res_map, &start]);
        let apk = build_zip(&[("AndroidManifest.xml", &manifest, true)], true, b"");

        let extracted = extract_apk_version_from_bytes(&apk).expect("expected apk version");
        let expected_code = (2_u64 << 32) | 0x001e_u64;
        assert_eq!(
            extracted,
            ApkVersionInfo {
                package_name: Some("com.example.game".to_owned()),
                version_name: Some("0.30".to_owned()),
                version_code: Some(expected_code),
            }
        );
    }

    #[test]
    fn resolves_obfuscated_attribute_names_via_resource_map_and_float_raw_version_name() {
        let strings = ["", "", "manifest", "package", "org.example.obf", "1.0"];
        let pool = encode_string_pool(&strings, true);
        let res_map = encode_resource_map(&[ATTR_VERSION_CODE, ATTR_VERSION_NAME]);
        let start = encode_start_element(
            2,
            &[
                (-1, 0, -1, RES_VALUE_TYPE_INT_DEC, 10),
                (-1, 1, 5, RES_VALUE_TYPE_FLOAT, 1.0_f32.to_bits()),
                (-1, 3, 4, RES_VALUE_TYPE_STRING, 4),
            ],
        );
        let manifest = wrap_xml_doc(&[&pool, &res_map, &start]);
        let extracted = parse_axml_manifest(&manifest).expect("expected parsed manifest");
        assert_eq!(
            extracted,
            ApkVersionInfo {
                package_name: Some("org.example.obf".to_owned()),
                version_name: Some("1.0".to_owned()),
                version_code: Some(10),
            }
        );
    }

    #[test]
    fn rejects_oversized_decompressed_manifest_zip_bomb_safely() {
        let huge = vec![0_u8; MAX_MANIFEST_UNCOMPRESSED_BYTES + 1024];
        let apk = build_zip(&[("AndroidManifest.xml", &huge, true)], false, b"");
        assert_eq!(extract_apk_version_from_bytes(&apk), None);

        // Even if the central directory lies and claims uncompressed_size == 100, bounded
        // decompression still catches the zip bomb without OOM.
        let mut forged = apk;
        let cd_sig = ZIP_CENTRAL_DIR_SIGNATURE.to_le_bytes();
        let cd_pos = forged
            .windows(4)
            .rposition(|w| w == cd_sig)
            .expect("central dir exists");
        forged[cd_pos + 24..cd_pos + 28].copy_from_slice(&100_u32.to_le_bytes());
        assert_eq!(extract_apk_version_from_bytes(&forged), None);
    }

    #[test]
    fn returns_none_on_missing_corrupt_or_non_apk_inputs() -> eyre::Result<()> {
        assert_eq!(extract_apk_version_from_bytes(b""), None);
        assert_eq!(extract_apk_version_from_bytes(b"not a zip at all"), None);

        // Valid ZIP without AndroidManifest.xml
        let no_manifest = build_zip(&[("readme.txt", b"hello", false)], false, b"");
        assert_eq!(extract_apk_version_from_bytes(&no_manifest), None);

        // Valid ZIP whose AndroidManifest.xml is plain text rather than AXML
        let plain_xml = build_zip(
            &[("AndroidManifest.xml", b"<manifest package=\"x\"/>", true)],
            false,
            b"",
        );
        assert_eq!(extract_apk_version_from_bytes(&plain_xml), None);

        // Crafted AXML with zero-size child chunk must not infinite-loop
        let mut bad_chunk = Vec::new();
        bad_chunk.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        bad_chunk.extend_from_slice(&8_u16.to_le_bytes());
        bad_chunk.extend_from_slice(&16_u32.to_le_bytes());
        bad_chunk.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        bad_chunk.extend_from_slice(&8_u16.to_le_bytes());
        bad_chunk.extend_from_slice(&0_u32.to_le_bytes());
        assert_eq!(parse_axml_manifest(&bad_chunk), None);

        // Missing file on disk
        let tmp = TempDir::new()?;
        assert_eq!(
            extract_apk_version_from_path(&tmp.path().join("missing.apk")),
            None
        );
        Ok(())
    }
}
