//! Media and binary attachments: magic-byte sniffing, dimensions, size limits,
//! UTF-8 text detection, base64 encoding/decoding, private upload storage,
//! and canonical content block filtering across model wire APIs.

use std.str
use std.enc
use std.crypto
use std.fs
use std.json
use std.json.{JsonBuilder}
use util
use json_util

pub const MAX_IMAGE_BYTES: i64  = 5 * 1024 * 1024
pub const MAX_FILE_BYTES: i64   = 20 * 1024 * 1024
pub const MAX_UPLOAD_BYTES: i64 = 32 * 1024 * 1024
pub const MAX_SIDE: i64         = 8000

pub const KIND_IMAGE: i64    = 0
pub const KIND_DOCUMENT: i64 = 1
pub const KIND_AUDIO: i64    = 2

pub const AUDIO_NONE: i64    = 0
pub const AUDIO_WAV_MP3: i64 = 1
pub const AUDIO_ALL: i64     = 2
pub const AUDIO_RESPONSES: i64 = 3

pub const FMT_NONE: i64 = 0
pub const FMT_PNG: i64  = 1
pub const FMT_JPEG: i64 = 2
pub const FMT_GIF: i64  = 3
pub const FMT_WEBP: i64 = 4
pub const FMT_PDF: i64  = 5
pub const FMT_WAV: i64  = 6
pub const FMT_MP3: i64  = 7
pub const FMT_OGG: i64  = 8
pub const FMT_FLAC: i64 = 9
pub const FMT_M4A: i64  = 10
pub const FMT_AAC: i64  = 11
pub const FMT_AIFF: i64 = 12

pub const PLACEHOLDER_IMAGE: str = "[image omitted: the current model does not accept images]"

pub struct MediaCaps {
    pub images: bool,
    pub pdf: bool,
    pub audio: i64,
}

pub struct Attachment {
    pub media_type: str,
    pub data: str, // base64
    pub name: str,
    pub err: str,
}

pub struct Dimensions {
    pub ok: bool,
    pub width: i64,
    pub height: i64,
}

pub struct SavedUpload {
    pub ok: bool,
    pub path: str,
    pub name: str,
}

pub fn fmt_kind(f: i64) -> i64 {
    if f >= FMT_PNG && f <= FMT_WEBP { return KIND_IMAGE }
    if f == FMT_PDF { return KIND_DOCUMENT }
    KIND_AUDIO
}

pub fn fmt_media_type(f: i64) -> str {
    if f == FMT_PNG { return "image/png" }
    if f == FMT_JPEG { return "image/jpeg" }
    if f == FMT_GIF { return "image/gif" }
    if f == FMT_WEBP { return "image/webp" }
    if f == FMT_PDF { return "application/pdf" }
    if f == FMT_WAV { return "audio/wav" }
    if f == FMT_MP3 { return "audio/mpeg" }
    if f == FMT_OGG { return "audio/ogg" }
    if f == FMT_FLAC { return "audio/flac" }
    if f == FMT_M4A { return "audio/mp4" }
    if f == FMT_AAC { return "audio/aac" }
    if f == FMT_AIFF { return "audio/aiff" }
    "application/octet-stream"
}

pub fn fmt_openai_audio(f: i64) -> str {
    if f == FMT_WAV { return "wav" }
    if f == FMT_MP3 { return "mp3" }
    ""
}

pub fn essence(mt: str) -> str {
    let sc = str.find(mt, ";")
    let bare = if sc >= 0 { str.slice(mt, 0, sc) } else { util.str_clone(mt) }
    util.trim_space(bare)
}

pub fn fmt_from_media_type(mt_in: str) -> i64 {
    let mt = str.to_lower(essence(mt_in))
    if str.eq(mt, "image/png") { return FMT_PNG }
    if str.eq(mt, "image/jpeg") || str.eq(mt, "image/jpg") { return FMT_JPEG }
    if str.eq(mt, "image/gif") { return FMT_GIF }
    if str.eq(mt, "image/webp") { return FMT_WEBP }
    if str.eq(mt, "application/pdf") { return FMT_PDF }
    if str.eq(mt, "audio/wav") || str.eq(mt, "audio/x-wav") || str.eq(mt, "audio/wave") { return FMT_WAV }
    if str.eq(mt, "audio/mpeg") || str.eq(mt, "audio/mp3") { return FMT_MP3 }
    if str.eq(mt, "audio/ogg") || str.eq(mt, "audio/opus") { return FMT_OGG }
    if str.eq(mt, "audio/flac") || str.eq(mt, "audio/x-flac") { return FMT_FLAC }
    if str.eq(mt, "audio/mp4") || str.eq(mt, "audio/m4a") || str.eq(mt, "audio/x-m4a") { return FMT_M4A }
    if str.eq(mt, "audio/aac") { return FMT_AAC }
    if str.eq(mt, "audio/aiff") || str.eq(mt, "audio/x-aiff") { return FMT_AIFF }
    FMT_NONE
}

pub fn kind_of_media_type(mt: str) -> i64 {
    let f = fmt_from_media_type(mt)
    if f != FMT_NONE { return fmt_kind(f) }
    let e = str.to_lower(essence(mt))
    if str.starts_with(e, "audio/") { return KIND_AUDIO }
    if str.eq(e, "application/pdf") { return KIND_DOCUMENT }
    KIND_IMAGE
}

fn bytes_eq_str(b: Bytes, off: i64, s: str) -> bool {
    let slen = str.len(s)
    if off < 0 || off + slen > b.len() { return false }
    var i: i64 = 0
    while i < slen {
        if (b[off + i] & 255) != str.byte_at(s, i) { return false }
        i += 1
    }
    true
}

/// Sniffs media format by magic bytes (PNG, JPEG, GIF, WebP, PDF, WAV, MP3, OGG, FLAC, M4A, AAC, AIFF).
pub fn sniff(b: Bytes) -> i64 {
    let n = b.len()
    if n >= 8 && (b[0] & 255) == 0x89 && (b[1] & 255) == 80 && (b[2] & 255) == 78 && (b[3] & 255) == 71 &&
       (b[4] & 255) == 13 && (b[5] & 255) == 10 && (b[6] & 255) == 0x1A && (b[7] & 255) == 10 {
        return FMT_PNG
    }
    if n >= 3 && (b[0] & 255) == 0xFF && (b[1] & 255) == 0xD8 && (b[2] & 255) == 0xFF {
        return FMT_JPEG
    }
    if n >= 6 && (bytes_eq_str(b, 0, "GIF87a") || bytes_eq_str(b, 0, "GIF89a")) {
        return FMT_GIF
    }
    if n >= 12 && bytes_eq_str(b, 0, "RIFF") {
        if bytes_eq_str(b, 8, "WEBP") { return FMT_WEBP }
        if bytes_eq_str(b, 8, "WAVE") { return FMT_WAV }
    }
    if n >= 12 && bytes_eq_str(b, 0, "FORM") {
        if bytes_eq_str(b, 8, "AIFF") || bytes_eq_str(b, 8, "AIFC") { return FMT_AIFF }
    }
    if n >= 5 && bytes_eq_str(b, 0, "%PDF-") { return FMT_PDF }
    if n >= 4 && bytes_eq_str(b, 0, "fLaC") { return FMT_FLAC }
    if n >= 5 && bytes_eq_str(b, 0, "OggS") && (b[4] & 255) == 0 {
        if n >= 35 && (b[28] & 255) == 0x80 && bytes_eq_str(b, 29, "theora") { return FMT_NONE }
        return FMT_OGG
    }
    if n >= 4 && bytes_eq_str(b, 0, "ID3") && (b[3] & 255) >= 2 && (b[3] & 255) <= 4 {
        return FMT_MP3
    }
    if n >= 3 && (b[0] & 255) == 0xFF {
        let b1 = b[1] & 255
        let b2 = b[2] & 255
        if (b1 & 0xF6) == 0xF0 { return FMT_AAC }
        let layer = (b1 >> 1) & 3
        if (b1 & 0xE0) == 0xE0 && ((b1 >> 3) & 3) != 1 && (layer == 1 || layer == 2) &&
           (b2 >> 4) != 15 && ((b2 >> 2) & 3) != 3 {
            return FMT_MP3
        }
    }
    if n >= 12 && bytes_eq_str(b, 4, "ftyp") {
        if bytes_eq_str(b, 8, "M4A ") || bytes_eq_str(b, 8, "M4B ") { return FMT_M4A }
        let box_sz = ((b[0] & 255) << 24) | ((b[1] & 255) << 16) | ((b[2] & 255) << 8) | (b[3] & 255)
        let box_end = if box_sz < n { box_sz } else { n }
        if box_end >= 20 && !bytes_eq_str(b, 8, "qt  ") && !bytes_eq_str(b, 8, "avif") && !bytes_eq_str(b, 8, "heic") {
            var off: i64 = 16
            while off + 4 <= box_end {
                if bytes_eq_str(b, off, "M4A ") || bytes_eq_str(b, off, "M4B ") { return FMT_M4A }
                off += 4
            }
        }
    }
    FMT_NONE
}

pub fn sniff_image(b: Bytes) -> i64 {
    let f = sniff(b)
    if f != FMT_NONE && fmt_kind(f) == KIND_IMAGE { return f }
    FMT_NONE
}

/// True when `b` looks like UTF-8 text (no NUL bytes, valid UTF-8, low control char ratio).
pub fn is_text_bytes(b: Bytes) -> bool {
    let n = b.len()
    if n == 0 { return true }
    let sample_len = if n < 8192 { n } else { 8192 }
    var i: i64 = 0
    var controls: i64 = 0
    while i < sample_len {
        let c = b[i] & 255
        if c == 0 { return false }
        if c < 9 || (c > 13 && c < 32) { controls += 1 }
        i += 1
    }
    // Trim incomplete UTF-8 sequence at boundary
    var check_len = sample_len
    if n > sample_len {
        var back: i64 = 0
        while check_len > 0 && back < 4 && util.is_continuation(b[check_len - 1] & 255) {
            check_len -= 1
            back += 1
        }
        if check_len > 0 {
            let lead = b[check_len - 1] & 255
            if lead >= 0xC0 {
                let need = if lead >= 0xF0 { 4 } else if lead >= 0xE0 { 3 } else { 2 }
                if sample_len - (check_len - 1) < need { check_len -= 1 }
            }
        }
    }
    let s = b.slice_str(0, check_len)
    if !str.is_valid_utf8(s) { return false }
    controls * 10 <= check_len * 3
}

pub fn has_image_extension(path: str) -> bool {
    let ext = str.to_lower(util.extension(path))
    str.eq(ext, ".png") || str.eq(ext, ".jpg") || str.eq(ext, ".jpeg") || str.eq(ext, ".gif") || str.eq(ext, ".webp")
}

pub fn mime_from_path(path: str) -> str {
    let ext = str.to_lower(util.extension(path))
    if str.eq(ext, ".png") { return "image/png" }
    if str.eq(ext, ".jpg") || str.eq(ext, ".jpeg") { return "image/jpeg" }
    if str.eq(ext, ".gif") { return "image/gif" }
    if str.eq(ext, ".webp") { return "image/webp" }
    if str.eq(ext, ".svg") { return "image/svg+xml" }
    if str.eq(ext, ".bmp") { return "image/bmp" }
    if str.eq(ext, ".pdf") { return "application/pdf" }
    if str.eq(ext, ".wav") { return "audio/wav" }
    if str.eq(ext, ".mp3") { return "audio/mpeg" }
    if str.eq(ext, ".ogg") || str.eq(ext, ".opus") { return "audio/ogg" }
    if str.eq(ext, ".flac") { return "audio/flac" }
    if str.eq(ext, ".m4a") { return "audio/mp4" }
    if str.eq(ext, ".aac") { return "audio/aac" }
    if str.eq(ext, ".aif") || str.eq(ext, ".aiff") { return "audio/aiff" }
    if str.eq(ext, ".mp4") { return "video/mp4" }
    if str.eq(ext, ".zip") { return "application/zip" }
    if str.eq(ext, ".gz") { return "application/gzip" }
    if str.eq(ext, ".tar") { return "application/x-tar" }
    if str.eq(ext, ".csv") { return "text/csv" }
    if str.eq(ext, ".json") { return "application/json" }
    if str.eq(ext, ".xml") { return "application/xml" }
    if str.eq(ext, ".html") || str.eq(ext, ".htm") { return "text/html" }
    if str.eq(ext, ".md") { return "text/markdown" }
    if str.eq(ext, ".txt") { return "text/plain" }
    if str.eq(ext, ".sqlite") || str.eq(ext, ".db") { return "application/vnd.sqlite3" }
    if str.eq(ext, ".wasm") { return "application/wasm" }
    "application/octet-stream"
}

fn be16(b: Bytes, off: i64) -> i64 {
    ((b[off] & 255) << 8) | (b[off + 1] & 255)
}

fn be32(b: Bytes, off: i64) -> i64 {
    ((b[off] & 255) << 24) | ((b[off + 1] & 255) << 16) | ((b[off + 2] & 255) << 8) | (b[off + 3] & 255)
}

fn le16(b: Bytes, off: i64) -> i64 {
    (b[off] & 255) | ((b[off + 1] & 255) << 8)
}

@cold
pub fn dimensions(f: i64, b: Bytes) -> Dimensions {
    let n = b.len()
    if f == FMT_PNG {
        if n < 24 { return Dimensions { ok: false, width: 0, height: 0 } }
        return Dimensions { ok: true, width: be32(b, 16), height: be32(b, 20) }
    }
    if f == FMT_GIF {
        if n < 10 { return Dimensions { ok: false, width: 0, height: 0 } }
        return Dimensions { ok: true, width: le16(b, 6), height: le16(b, 8) }
    }
    if f == FMT_JPEG {
        var i: i64 = 2
        while i + 4 <= n {
            if (b[i] & 255) != 0xFF { return Dimensions { ok: false, width: 0, height: 0 } }
            let marker = b[i + 1] & 255
            if marker == 0xFF { i += 1; continue }
            if marker == 0xD8 || marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7) { i += 2; continue }
            let seg_len = be16(b, i + 2)
            let is_sof = marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC
            if is_sof {
                if i + 9 > n { return Dimensions { ok: false, width: 0, height: 0 } }
                return Dimensions { ok: true, width: be16(b, i + 7), height: be16(b, i + 5) }
            }
            if seg_len < 2 { return Dimensions { ok: false, width: 0, height: 0 } }
            i += 2 + seg_len
        }
        return Dimensions { ok: false, width: 0, height: 0 }
    }
    if f == FMT_WEBP {
        if n < 30 { return Dimensions { ok: false, width: 0, height: 0 } }
        if bytes_eq_str(b, 12, "VP8X") {
            let w = 1 + ((b[24] & 255) | ((b[25] & 255) << 8) | ((b[26] & 255) << 16))
            let h = 1 + ((b[27] & 255) | ((b[28] & 255) << 8) | ((b[29] & 255) << 16))
            return Dimensions { ok: true, width: w, height: h }
        }
        if bytes_eq_str(b, 12, "VP8 ") {
            return Dimensions { ok: true, width: le16(b, 26) & 0x3FFF, height: le16(b, 28) & 0x3FFF }
        }
        if bytes_eq_str(b, 12, "VP8L") {
            let b0 = b[21] & 255
            let b1 = b[22] & 255
            let b2 = b[23] & 255
            let b3 = b[24] & 255
            let w = 1 + (b0 | ((b1 & 0x3F) << 8))
            let h = 1 + ((b1 >> 6) | (b2 << 2) | ((b3 & 0x0F) << 10))
            return Dimensions { ok: true, width: w, height: h }
        }
    }
    Dimensions { ok: false, width: 0, height: 0 }
}

@cold
pub fn from_image_bytes(b: Bytes) -> Attachment {
    let f = sniff_image(b)
    if f == FMT_NONE {
        return Attachment { media_type: "", data: "", name: "", err: "not a PNG, JPEG, GIF or WebP image" }
    }
    if b.len() > MAX_IMAGE_BYTES {
        return Attachment { media_type: "", data: "", name: "", err: "image is larger than 5 MB" }
    }
    let dims = dimensions(f, b)
    if dims.ok && (dims.width > MAX_SIDE || dims.height > MAX_SIDE) {
        return Attachment { media_type: "", data: "", name: "", err: "image is larger than 8000x8000 pixels" }
    }
    Attachment { media_type: fmt_media_type(f), data: enc.base64_encode_bytes(b), name: "", err: "" }
}

@cold
pub fn media_from_bytes(b: Bytes, name: str) -> Attachment {
    let f = sniff(b)
    if f == FMT_NONE {
        return Attachment { media_type: "", data: "", name: "", err: "not a supported image, PDF or audio file" }
    }
    let k = fmt_kind(f)
    if k == KIND_IMAGE {
        if b.len() > MAX_IMAGE_BYTES {
            return Attachment { media_type: "", data: "", name: "", err: "image is larger than 5 MB" }
        }
        let dims = dimensions(f, b)
        if dims.ok && (dims.width > MAX_SIDE || dims.height > MAX_SIDE) {
            return Attachment { media_type: "", data: "", name: "", err: "image is larger than 8000x8000 pixels" }
        }
    } else if b.len() > MAX_FILE_BYTES {
        return Attachment { media_type: "", data: "", name: "", err: "file is larger than 20 MB" }
    }
    Attachment { media_type: fmt_media_type(f), data: enc.base64_encode_bytes(b), name: util.str_clone(name), err: "" }
}

@cold
pub fn from_base64_image(media_type: str, b64_in: str) -> Attachment {
    let b64 = util.trim_space(b64_in)
    if str.len(b64) == 0 {
        return Attachment { media_type: "", data: "", name: "", err: "not a PNG, JPEG, GIF or WebP image" }
    }
    let raw = enc.base64_decode(b64)
    if raw.len() == 0 {
        return Attachment { media_type: "", data: "", name: "", err: "not a PNG, JPEG, GIF or WebP image" }
    }
    if raw.len() > MAX_IMAGE_BYTES {
        return Attachment { media_type: "", data: "", name: "", err: "image is larger than 5 MB" }
    }
    let f = sniff_image(raw)
    if f == FMT_NONE {
        return Attachment { media_type: "", data: "", name: "", err: "not a PNG, JPEG, GIF or WebP image" }
    }
    let decl = fmt_from_media_type(media_type)
    if decl != FMT_NONE && decl != f {
        return Attachment { media_type: "", data: "", name: "", err: "not a PNG, JPEG, GIF or WebP image" }
    }
    let dims = dimensions(f, raw)
    if dims.ok && (dims.width > MAX_SIDE || dims.height > MAX_SIDE) {
        return Attachment { media_type: "", data: "", name: "", err: "image is larger than 8000x8000 pixels" }
    }
    Attachment { media_type: fmt_media_type(f), data: b64, name: "", err: "" }
}

@cold
pub fn from_base64_audio(media_type: str, b64_in: str, name: str) -> Attachment {
    let b64 = util.trim_space(b64_in)
    let raw = enc.base64_decode(b64)
    if raw.len() == 0 {
        return Attachment { media_type: "", data: "", name: "", err: "not a WAV, MP3, OGG, FLAC, M4A, AAC or AIFF audio file" }
    }
    if raw.len() > MAX_FILE_BYTES {
        return Attachment { media_type: "", data: "", name: "", err: "file is larger than 20 MB" }
    }
    let f = sniff(raw)
    if f == FMT_NONE || fmt_kind(f) != KIND_AUDIO {
        return Attachment { media_type: "", data: "", name: "", err: "not a WAV, MP3, OGG, FLAC, M4A, AAC or AIFF audio file" }
    }
    let decl = fmt_from_media_type(media_type)
    if decl != FMT_NONE && decl != f {
        return Attachment { media_type: "", data: "", name: "", err: "not a WAV, MP3, OGG, FLAC, M4A, AAC or AIFF audio file" }
    }
    if decl == FMT_NONE && str.len(media_type) > 0 {
        return Attachment { media_type: "", data: "", name: "", err: "not a WAV, MP3, OGG, FLAC, M4A, AAC or AIFF audio file" }
    }
    Attachment { media_type: fmt_media_type(f), data: b64, name: util.str_clone(name), err: "" }
}

/// Canonical media block JSON (`{"type":"image"|"document"|"audio","source":...}`).
pub fn block_json(att: Attachment) -> str {
    let k = kind_of_media_type(att.media_type)
    let kind_name = if k == KIND_IMAGE { "image" } else if k == KIND_DOCUMENT { "document" } else { "audio" }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("type", kind_name)
    jb.key("source")
    jb.begin_obj()
    jb.kv_str("type", "base64")
    jb.kv_str("media_type", att.media_type)
    jb.kv_str("data", att.data)
    jb.end_obj()
    if str.len(att.name) > 0 && k != KIND_IMAGE {
        jb.kv_str("title", att.name)
    }
    jb.end_obj()
    jb.finish()
}

/// Lightweight text block JSON referencing a binary or oversized file on disk.
pub fn binary_ref_block_json(path: str, name: str, media_type: str, size: i64) -> str {
    let mt = if str.len(media_type) > 0 { util.str_clone(media_type) } else { mime_from_path(if str.len(name) > 0 { name } else { path }) }
    let show_name = str.len(name) > 0 && !str.eq(util.basename(path), name)
    let text = if show_name {
        "<attached-file path=\"" + path + "\" name=\"" + name + "\" media_type=\"" + mt + "\" bytes=\"" + str.from_i64(size) + "\" binary=\"true\" />"
    } else {
        "<attached-file path=\"" + path + "\" media_type=\"" + mt + "\" bytes=\"" + str.from_i64(size) + "\" binary=\"true\" />"
    }
    var jb = JsonBuilder.new()
    jb.begin_obj()
    jb.kv_str("type", "text")
    jb.kv_str("text", text)
    jb.end_obj()
    jb.finish()
}

pub fn data_url(media_type: str, b64: str) -> str {
    "data:" + media_type + ";base64," + b64
}

pub fn upload_name(raw: str) -> str {
    var base = util.str_clone(raw)
    let sl = str.rfind(base, "/")
    if sl >= 0 { base = str.slice(base, sl + 1, str.len(base)) }
    let bs = str.rfind(base, "\\")
    if bs >= 0 { base = str.slice(base, bs + 1, str.len(base)) }
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < str.len(base) {
        let c = str.byte_at(base, i)
        if c >= 0x20 && c != 0x7F && c != 58 { sb.push_byte(c) }
        i += 1
    }
    var n = util.trim_start_chars(util.trim_end_chars(sb.finish(), " ."), " .")
    if str.len(n) == 0 { return "file" }
    util.cut_utf8(n, 200)
}

pub fn save_upload(data_dir: str, raw_name: str, data: Bytes) -> SavedUpload with fs.Write {
    let name = upload_name(raw_name)
    let rnd = util.hex_bytes(crypto.random_bytes(8))
    let dir = util.path_join3(data_dir, "uploads", rnd)
    let path = util.path_join(dir, name)
    let ok = util.write_bytes_mkdir_mode(path, data, 0o600)
    SavedUpload { ok: ok, path: path, name: name }
}

pub fn supports_attachment(media_type: str, caps: MediaCaps) -> bool {
    let k = kind_of_media_type(media_type)
    if k == KIND_IMAGE { return caps.images }
    if k == KIND_DOCUMENT { return caps.pdf }
    if caps.audio == AUDIO_NONE { return false }
    if caps.audio == AUDIO_ALL { return true }
    let f = fmt_from_media_type(media_type)
    if caps.audio == AUDIO_RESPONSES {
        return f == FMT_WAV || f == FMT_MP3 || f == FMT_M4A || f == FMT_OGG
    }
    str.len(fmt_openai_audio(f)) > 0
}

pub fn placeholder_for(media_type: str, name: str, caps: MediaCaps) -> str {
    let k = kind_of_media_type(media_type)
    if k == KIND_IMAGE { return PLACEHOLDER_IMAGE }
    if k == KIND_DOCUMENT {
        if str.len(name) > 0 { return "[PDF \"" + name + "\" omitted: the current model does not accept PDFs]" }
        return "[PDF omitted: the current model does not accept PDFs]"
    }
    if caps.audio == AUDIO_RESPONSES {
        return "[audio (" + media_type + ") omitted: unsupported audio format for the Responses API]"
    }
    if caps.audio == AUDIO_WAV_MP3 {
        if str.len(name) > 0 { return "[audio \"" + name + "\" (" + media_type + ") omitted: this API only accepts WAV and MP3 audio]" }
        return "[audio (" + media_type + ") omitted: this API only accepts WAV and MP3 audio]"
    }
    if str.len(name) > 0 { return "[audio \"" + name + "\" omitted: the current model does not accept audio]" }
    "[audio omitted: the current model does not accept audio]"
}

/// Replaces unsupported media blocks in a canonical messages JSON array with text placeholders.
pub fn filter_media_messages(msgs_json: str, caps: MediaCaps) -> str {
    if str.find(msgs_json, "\"image\"") < 0 && str.find(msgs_json, "\"document\"") < 0 &&
       str.find(msgs_json, "\"audio\"") < 0 && str.find(msgs_json, "\"images\"") < 0 &&
       str.find(msgs_json, "\"attachments\"") < 0 {
        return util.str_clone(msgs_json)
    }
    let doc = json.parse(msgs_json)
    if !doc.is_valid() || doc.root_kind() != json_util.J_ARRAY { return util.str_clone(msgs_json) }
    var out_msgs = StrVec.new()
    let end = doc.node_end(0)
    var cur: i64 = 1
    while cur < end {
        let role = doc.obj_get_str(cur, "role")
        let c_idx = doc.obj_find(cur, "content")
        if c_idx < 0 || doc.node_kind(c_idx) != json_util.J_ARRAY {
            out_msgs.push(json_util.node_raw(doc, cur))
            cur = doc.node_next(cur)
            continue
        }
        var new_blocks = StrVec.new()
        let c_end = doc.node_end(c_idx)
        var bi = c_idx + 1
        while bi < c_end {
            let bt = doc.obj_get_str(bi, "type")
            if str.eq(bt, "image") || str.eq(bt, "document") || str.eq(bt, "audio") {
                let src_idx = doc.obj_find(bi, "source")
                let mt = if src_idx >= 0 { doc.obj_get_str(src_idx, "media_type") } else { "" }
                let title = doc.obj_get_str(bi, "title")
                if supports_attachment(mt, caps) {
                    new_blocks.push(json_util.node_raw(doc, bi))
                } else {
                    var jb = JsonBuilder.new()
                    jb.begin_obj(); jb.kv_str("type", "text"); jb.kv_str("text", placeholder_for(mt, title, caps)); jb.end_obj()
                    new_blocks.push(jb.finish())
                }
            } else if str.eq(bt, "tool_result") {
                let imgs_idx = doc.obj_find(bi, "images")
                let atts_idx = doc.obj_find(bi, "attachments")
                if imgs_idx < 0 && atts_idx < 0 {
                    new_blocks.push(json_util.node_raw(doc, bi))
                } else {
                    var kept_imgs = StrVec.new()
                    var kept_atts = StrVec.new()
                    var notes = StringBuilder.new()
                    if imgs_idx >= 0 && doc.node_kind(imgs_idx) == json_util.J_ARRAY {
                        var ii = imgs_idx + 1
                        let iend = doc.node_end(imgs_idx)
                        while ii < iend {
                            let mt = doc.obj_get_str(ii, "media_type")
                            let nm = doc.obj_get_str(ii, "name")
                            if supports_attachment(mt, caps) {
                                kept_imgs.push(json_util.node_raw(doc, ii))
                            } else {
                                notes.push_byte(10)
                                notes.push_str(placeholder_for(mt, nm, caps))
                            }
                            ii = doc.node_next(ii)
                        }
                    }
                    if atts_idx >= 0 && doc.node_kind(atts_idx) == json_util.J_ARRAY {
                        var ai = atts_idx + 1
                        let aend = doc.node_end(atts_idx)
                        while ai < aend {
                            let mt = doc.obj_get_str(ai, "media_type")
                            let nm = doc.obj_get_str(ai, "name")
                            if supports_attachment(mt, caps) {
                                kept_atts.push(json_util.node_raw(doc, ai))
                            } else {
                                notes.push_byte(10)
                                notes.push_str(placeholder_for(mt, nm, caps))
                            }
                            ai = doc.node_next(ai)
                        }
                    }
                    let extra = notes.finish()
                    var jb = JsonBuilder.new()
                    jb.begin_obj()
                    jb.kv_str("type", "tool_result")
                    jb.kv_str("tool_use_id", doc.obj_get_str(bi, "tool_use_id"))
                    jb.kv_str("content", doc.obj_get_str(bi, "content") + extra)
                    if doc.obj_get_bool(bi, "is_error") { jb.kv_bool("is_error", true) }
                    if kept_imgs.len() > 0 { jb.kv_raw("images", json_util.rawvec_to_json(kept_imgs)) }
                    if kept_atts.len() > 0 { jb.kv_raw("attachments", json_util.rawvec_to_json(kept_atts)) }
                    jb.end_obj()
                    new_blocks.push(jb.finish())
                }
            } else {
                new_blocks.push(json_util.node_raw(doc, bi))
            }
            bi = doc.node_next(bi)
        }
        var mjb = JsonBuilder.new()
        mjb.begin_obj()
        mjb.kv_str("role", role)
        mjb.kv_raw("content", json_util.rawvec_to_json(new_blocks))
        let src_tag = doc.obj_get_str(cur, "_src")
        if str.len(src_tag) > 0 { mjb.kv_str("_src", src_tag) }
        mjb.end_obj()
        out_msgs.push(mjb.finish())
        cur = doc.node_next(cur)
    }
    json_util.rawvec_to_json(out_msgs)
}

test "media sniff and png dimensions" {
    let png = enc.base64_decode("iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAEUlEQVR4nGP4z8DwH4QZYAwAR8oH+WdZbrcAAAAASUVORK5CYII=")
    assert(sniff(png) == FMT_PNG)
    let d = dimensions(FMT_PNG, png)
    assert(d.ok && d.width == 2 && d.height == 2)
    assert(sniff(Bytes.from_str("%PDF-1.4\n")) == FMT_PDF)
    var wav = Bytes.from_str("RIFF$")
    wav.push(0); wav.push(0); wav.push(0)
    wav.push_str("WAVEfmt ")
    assert(sniff(wav) == FMT_WAV)
    assert(is_text_bytes(Bytes.from_str("hello world\n")))
    assert(!is_text_bytes(png))
}
