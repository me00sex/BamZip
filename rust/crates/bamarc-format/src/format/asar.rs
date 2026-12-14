//! ASAR (Electron archive) reader and writer.
//!
//! Layout (verified against real-world `app.asar` files): four little-endian
//! u32 lengths — `4`, the header-pickle size, the string-pickle payload size
//! and the JSON header length — followed by the JSON file tree, padding to a
//! 4-byte boundary, then the concatenated file data.  JSON file nodes carry
//! `size` and a string `offset` relative to the start of the data section;
//! `unpack: true` files live outside the archive (in `<archive>.unpacked/`)
//! and `link` nodes are symlinks.
//!
//! Reference: <https://github.com/electron/asar>

use std::io::{Read, Write};

use crate::error::{Error, Result};
use crate::format::{Format, FormatReader, FormatWriter};
use crate::metadata::{ArchiveMetadata, EntryMetadata};

/// ASAR archive reader.  The header is parsed eagerly; file contents are
/// served from the in-memory archive image.
pub struct AsarReader<R: Read> {
    _phantom: std::marker::PhantomData<R>,
    meta: ArchiveMetadata,
    entries: Vec<(EntryMetadata, Option<Vec<u8>>)>,
    idx: usize,
    pos: usize,
}

impl<R: Read> AsarReader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        let mut data = Vec::new();
        inner.read_to_end(&mut data)?;
        let (json, data_start) = parse_asar_header(&data)?;
        let mut entries: Vec<(EntryMetadata, Option<Vec<u8>>)> = Vec::new();
        walk_tree(&json, "", &data, data_start, &mut entries, 0)?;
        let mut meta = ArchiveMetadata {
            format: Format::Asar,
            ..Default::default()
        };
        meta.entry_count = entries.len() as u64;
        meta.total_size = entries.iter().map(|(m, _)| m.size).sum();
        meta.compressed_size = data.len() as u64;
        Ok(Self {
            _phantom: std::marker::PhantomData,
            meta,
            entries,
            idx: 0,
            pos: 0,
        })
    }
}

fn parse_asar_header(data: &[u8]) -> Result<(Json, usize)> {
    let u32_at =
        |o: usize| -> u32 { u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]) };
    // Modern layout: [4][pickle size][payload size][json len][json][pad].
    // Older files omit the first length; accept the first candidate whose
    // JSON parses.
    let mut candidates: Vec<(usize, usize)> = Vec::new();
    if data.len() >= 16 {
        candidates.push((16, u32_at(12) as usize));
    }
    if data.len() >= 12 {
        candidates.push((12, u32_at(8) as usize));
    }
    for (off, len) in candidates {
        if off + len > data.len() || data.get(off) != Some(&b'{') {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(&data[off..off + len]) {
            if let Ok(json) = Json::parse(text) {
                let data_start = align4(off + len);
                if data_start <= data.len() {
                    return Ok((json, data_start));
                }
            }
        }
    }
    Err(Error::invalid_header("asar: bad header"))
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn walk_tree(
    node: &Json,
    prefix: &str,
    data: &[u8],
    data_start: usize,
    out: &mut Vec<(EntryMetadata, Option<Vec<u8>>)>,
    depth: usize,
) -> Result<()> {
    if depth > 128 {
        return Err(Error::corrupted("asar: directory nesting too deep"));
    }
    let files = node
        .as_obj()
        .and_then(|o| o.iter().find(|(k, _)| k == "files").map(|(_, v)| v))
        .ok_or_else(|| Error::invalid_header("asar: node without files"))?;
    let obj = files
        .as_obj()
        .ok_or_else(|| Error::invalid_header("asar: files not an object"))?;
    for (name, child) in obj {
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let cmap = child.as_obj();
        let get = |k: &str| cmap.and_then(|o| o.iter().find(|(kk, _)| kk == k).map(|(_, v)| v));
        if get("files").map(|f| f.as_obj().is_some()).unwrap_or(false) {
            let mut m = EntryMetadata::file(&path);
            m.kind = crate::entry::EntryKind::Directory;
            m.permissions = crate::metadata::Permissions::directory(0o755);
            out.push((m, Some(Vec::new())));
            walk_tree(child, &path, data, data_start, out, depth + 1)?;
        } else if let Some(link) = get("link").and_then(|v| v.as_str()) {
            let mut m = EntryMetadata::file(&path);
            m.kind = crate::entry::EntryKind::Symlink;
            m.link_target = Some(link.to_string());
            out.push((m, Some(Vec::new())));
        } else {
            let size = get("size").and_then(|v| v.as_num()).unwrap_or(0.0) as u64;
            let unpack = get("unpack").and_then(|v| v.as_bool()).unwrap_or(false);
            let mut m = EntryMetadata::file(&path);
            m.size = size;
            m.compressed_size = size;
            if unpack {
                out.push((m, None));
            } else {
                let offset: usize = get("offset")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| Error::corrupted("asar: file without offset"))?;
                let Some(start) = data_start.checked_add(offset) else {
                    return Err(Error::corrupted("asar: file offset overflow"));
                };
                let Some(end) = start.checked_add(size as usize) else {
                    return Err(Error::corrupted("asar: file extends past archive"));
                };
                if end > data.len() || end < start {
                    return Err(Error::corrupted("asar: file extends past archive"));
                }
                out.push((m, Some(data[start..end].to_vec())));
            }
        }
    }
    Ok(())
}

impl<R: Read> FormatReader for AsarReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.idx >= self.entries.len() {
            return Ok(None);
        }
        self.pos = 0;
        self.idx += 1;
        Ok(Some(self.entries[self.idx - 1].0.clone()))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.idx == 0 || self.idx > self.entries.len() {
            return Ok(0);
        }
        let data = self.entries[self.idx - 1]
            .1
            .as_ref()
            .ok_or_else(|| Error::unsupported_format("asar: unpacked file is external"))?;
        let n = buf.len().min(data.len() - self.pos);
        buf[..n].copy_from_slice(&data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        if self.idx == 0 || self.idx > self.entries.len() {
            return Ok(Vec::new());
        }
        let data = self.entries[self.idx - 1]
            .1
            .as_ref()
            .ok_or_else(|| Error::unsupported_format("asar: unpacked file is external"))?;
        let out = data[self.pos..].to_vec();
        self.pos = data.len();
        Ok(out)
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

/// ASAR archive writer.  Entries are buffered in memory until `finish()`
/// because the JSON header (written first) must contain every file offset.
pub struct AsarWriter<W: Write> {
    inner: W,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    current: Option<(EntryMetadata, Vec<u8>)>,
}

impl<W: Write> AsarWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            entries: Vec::new(),
            current: None,
        }
    }
}

enum WNode {
    Dir(Vec<(String, WNode)>),
    File { offset: u64, size: u64 },
    Link(String),
}

fn tree_insert(children: &mut Vec<(String, WNode)>, parts: &[&str], node: WNode) {
    if parts.len() == 1 {
        children.push((parts[0].to_string(), node));
        return;
    }
    let idx = match children.iter().position(|(n, _)| n == parts[0]) {
        Some(i) => i,
        None => {
            children.push((parts[0].to_string(), WNode::Dir(Vec::new())));
            children.len() - 1
        }
    };
    if let WNode::Dir(sub) = &mut children[idx].1 {
        tree_insert(sub, &parts[1..], node)
    }
}

fn json_escape(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_node(node: &WNode, out: &mut String) {
    match node {
        WNode::Dir(children) => {
            out.push_str("{\"files\":{");
            for (i, (name, child)) in children.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                json_escape(name, out);
                out.push(':');
                write_node(child, out);
            }
            out.push_str("}}");
        }
        WNode::File { offset, size } => {
            out.push_str(&format!("{{\"size\":{},\"offset\":\"{}\"}}", size, offset));
        }
        WNode::Link(target) => {
            out.push_str("{\"link\":");
            json_escape(target, out);
            out.push('}');
        }
    }
}

impl<W: Write> FormatWriter for AsarWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        if let Some(cur) = self.current.take() {
            self.entries.push(cur);
        }
        self.current = Some((meta.clone(), Vec::new()));
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        match &mut self.current {
            Some((_, data)) => {
                data.extend_from_slice(buf);
                Ok(buf.len())
            }
            None => Ok(0),
        }
    }

    fn finish_entry(&mut self) -> Result<()> {
        if let Some(cur) = self.current.take() {
            self.entries.push(cur);
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if let Some(cur) = self.current.take() {
            self.entries.push(cur);
        }
        // Assign offsets in insertion order and build the JSON tree.
        let mut root: Vec<(String, WNode)> = Vec::new();
        let mut offset: u64 = 0;
        let mut blob: Vec<u8> = Vec::new();
        for (meta, data) in &self.entries {
            let parts: Vec<&str> = meta.name.split('/').filter(|p| !p.is_empty()).collect();
            if parts.is_empty() {
                continue;
            }
            if meta.kind == crate::entry::EntryKind::Symlink {
                let target = meta.link_target.clone().unwrap_or_default();
                tree_insert(&mut root, &parts, WNode::Link(target));
            } else if meta.kind == crate::entry::EntryKind::Directory {
                tree_insert(&mut root, &parts, WNode::Dir(Vec::new()));
            } else {
                tree_insert(
                    &mut root,
                    &parts,
                    WNode::File {
                        offset,
                        size: data.len() as u64,
                    },
                );
                offset += data.len() as u64;
                blob.extend_from_slice(data);
            }
        }
        let mut json = String::from("{\"files\":{");
        for (i, (name, node)) in root.iter().enumerate() {
            if i > 0 {
                json.push(',');
            }
            json_escape(name, &mut json);
            json.push(':');
            write_node(node, &mut json);
        }
        json.push_str("}}");
        let jb = json.as_bytes();
        let pad = (4 - (jb.len() % 4)) % 4;
        let v12 = jb.len() as u32;
        let v8 = 4 + v12 + pad as u32;
        let v4 = 4 + v8;
        for v in [4u32, v4, v8, v12] {
            self.inner.write_all(&v.to_le_bytes())?;
        }
        self.inner.write_all(jb)?;
        self.inner.write_all(&vec![0u8; pad])?;
        self.inner.write_all(&blob)?;
        self.inner.flush()?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Minimal JSON parser (enough for ASAR headers; no serde dependency).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    // 배열 원소는 읽지 않으므로 파싱만 하고 버립니다.
    Arr,
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn as_obj(&self) -> Option<&Vec<(String, Json)>> {
        match self {
            Json::Obj(m) => Some(m),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_num(&self) -> Option<f64> {
        match self {
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn parse(text: &str) -> Result<Json> {
        let mut p = JsonParser {
            chars: text.chars().peekable(),
            depth: 0,
        };
        p.skip_ws();
        let v = p.value()?;
        Ok(v)
    }
}

struct JsonParser<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while matches!(self.chars.peek(), Some(c) if c.is_whitespace()) {
            self.chars.next();
        }
    }

    fn value(&mut self) -> Result<Json> {
        self.depth += 1;
        if self.depth > 128 {
            return Err(Error::corrupted("asar: json nesting too deep"));
        }
        let r = self.value_inner();
        self.depth -= 1;
        r
    }

    fn value_inner(&mut self) -> Result<Json> {
        self.skip_ws();
        match self.chars.next() {
            Some('{') => {
                let mut obj = Vec::new();
                loop {
                    self.skip_ws();
                    if self.chars.peek() == Some(&'}') {
                        self.chars.next();
                        break;
                    }
                    let key = match self.value()? {
                        Json::Str(s) => s,
                        _ => return Err(Error::corrupted("asar: json key not a string")),
                    };
                    self.skip_ws();
                    if self.chars.next() != Some(':') {
                        return Err(Error::corrupted("asar: json expected ':'"));
                    }
                    let val = self.value()?;
                    obj.push((key, val));
                    self.skip_ws();
                    match self.chars.next() {
                        Some(',') => continue,
                        Some('}') => break,
                        _ => return Err(Error::corrupted("asar: json expected ',' or '}'")),
                    }
                }
                Ok(Json::Obj(obj))
            }
            Some('[') => {
                let mut arr = Vec::new();
                loop {
                    self.skip_ws();
                    if self.chars.peek() == Some(&']') {
                        self.chars.next();
                        break;
                    }
                    arr.push(self.value()?);
                    self.skip_ws();
                    match self.chars.next() {
                        Some(',') => continue,
                        Some(']') => break,
                        _ => return Err(Error::corrupted("asar: json expected ',' or ']'")),
                    }
                }
                Ok(Json::Arr)
            }
            Some('"') => Ok(Json::Str(self.string()?)),
            Some('t') => {
                self.expect_lit("rue")?;
                Ok(Json::Bool(true))
            }
            Some('f') => {
                self.expect_lit("alse")?;
                Ok(Json::Bool(false))
            }
            Some('n') => {
                self.expect_lit("ull")?;
                Ok(Json::Null)
            }
            Some(c) if c == '-' || c.is_ascii_digit() => {
                let mut s = String::new();
                s.push(c);
                while matches!(self.chars.peek(), Some(c) if c.is_ascii_digit() || matches!(c, '.'|'e'|'E'|'+'|'-'))
                {
                    s.push(self.chars.next().unwrap());
                }
                s.parse::<f64>()
                    .map(Json::Num)
                    .map_err(|_| Error::corrupted("asar: json bad number"))
            }
            _ => Err(Error::corrupted("asar: json unexpected character")),
        }
    }

    fn expect_lit(&mut self, lit: &str) -> Result<()> {
        for ch in lit.chars() {
            if self.chars.next() != Some(ch) {
                return Err(Error::corrupted("asar: json bad literal"));
            }
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let c = self
                .chars
                .next()
                .ok_or_else(|| Error::corrupted("asar: json bad \\u escape"))?;
            v = v * 16
                + c.to_digit(16)
                    .ok_or_else(|| Error::corrupted("asar: json bad \\u escape"))?;
        }
        Ok(v)
    }

    fn string(&mut self) -> Result<String> {
        let mut s = String::new();
        loop {
            match self.chars.next() {
                None => return Err(Error::corrupted("asar: json unterminated string")),
                Some('"') => break,
                Some('\\') => match self.chars.next() {
                    Some('"') => s.push('"'),
                    Some('\\') => s.push('\\'),
                    Some('/') => s.push('/'),
                    Some('b') => s.push('\u{0008}'),
                    Some('f') => s.push('\u{000C}'),
                    Some('n') => s.push('\n'),
                    Some('r') => s.push('\r'),
                    Some('t') => s.push('\t'),
                    Some('u') => {
                        let hi = self.hex4()?;
                        if (0xD800..0xDC00).contains(&hi) {
                            // Surrogate pair.
                            if self.chars.next() != Some('\\') || self.chars.next() != Some('u') {
                                return Err(Error::corrupted("asar: json bad surrogate"));
                            }
                            let lo = self.hex4()?;
                            if !(0xDC00..0xE000).contains(&lo) {
                                return Err(Error::corrupted("asar: json bad low surrogate"));
                            }
                            let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                            s.push(
                                char::from_u32(cp)
                                    .ok_or_else(|| Error::corrupted("asar: json bad codepoint"))?,
                            );
                        } else {
                            s.push(
                                char::from_u32(hi)
                                    .ok_or_else(|| Error::corrupted("asar: json bad codepoint"))?,
                            );
                        }
                    }
                    _ => return Err(Error::corrupted("asar: json bad escape")),
                },
                Some(c) => s.push(c),
            }
        }
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_asar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        {
            let mut w: AsarWriter<&mut Vec<u8>> = AsarWriter::new(&mut out);
            for (name, data) in entries {
                let mut m = EntryMetadata::file(*name);
                m.size = data.len() as u64;
                w.start_entry(&m).unwrap();
                w.write(data).unwrap();
                w.finish_entry().unwrap();
            }
            w.finish().unwrap();
        }
        out
    }

    #[test]
    fn roundtrip_nested_files() {
        let bytes = build_asar(&[
            ("package.json", b"{\"name\":\"demo\"}"),
            ("lib/util.js", b"module.exports = 1;\n"),
            ("lib/deep/data.bin", &[0u8, 1, 2, 3, 255][..]),
        ]);
        let mut r = AsarReader::new(Cursor::new(bytes)).unwrap();
        let mut got: Vec<(String, Vec<u8>)> = Vec::new();
        let mut dirs = Vec::new();
        while let Some(m) = r.next_entry().unwrap() {
            if m.kind == crate::entry::EntryKind::Directory {
                dirs.push(m.name.clone());
            } else {
                got.push((m.name.clone(), r.read_to_end().unwrap()));
            }
        }
        assert_eq!(
            got,
            vec![
                ("package.json".to_string(), b"{\"name\":\"demo\"}".to_vec()),
                ("lib/util.js".to_string(), b"module.exports = 1;\n".to_vec()),
                ("lib/deep/data.bin".to_string(), vec![0u8, 1, 2, 3, 255]),
            ]
        );
        assert!(dirs.contains(&"lib".to_string()));
        assert!(dirs.contains(&"lib/deep".to_string()));
    }

    #[test]
    fn rejects_garbage() {
        assert!(AsarReader::new(Cursor::new(b"not an asar file".to_vec())).is_err());
    }
}
