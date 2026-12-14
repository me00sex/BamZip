// XAR 아카이브의 해독과 생성을 담당하는 백엔드

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use bamarc_api::{ArchiveBackend, Entry, Error, Options, Result};

use crate::common::{collect_inputs, enforce_limits, ensure_parent, safe_join};

/// 최소 XML 노드이다. 속성 목록과 자식과 텍스트를 보관한다.
#[derive(Debug, Clone, Default)]
struct XmlNode {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<XmlNode>,
    text: String,
}

impl XmlNode {
    /// 이름이 같은 첫 자식을 찾는다.
    fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children.iter().find(|c| c.name == name)
    }

    /// 이름이 같은 첫 자식의 텍스트를 찾는다.
    fn child_text(&self, name: &str) -> Option<String> {
        self.child(name).map(|c| c.text.clone())
    }

    /// 속성 값을 찾는다.
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// XML 엔터티를 문자 그대로 되돌린다.
fn xml_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let Some(end) = tail.find(';') else {
            out.push_str(tail);
            break;
        };
        let entity = &tail[1..end];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                let parsed = if let Some(hex) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse::<u32>().ok()
                } else {
                    None
                };
                match parsed.and_then(char::from_u32) {
                    Some(ch) => out.push(ch),
                    None => out.push_str(&tail[..=end]),
                }
            }
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// XML 텍스트를 표시용으로 이스케이프한다.
fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// 작은 XML 파서이다. 선언과 주석과 DOCTYPE을 건너뛴다.
struct XmlParser<'a> {
    text: &'a str,
    pos: usize,
}

impl<'a> XmlParser<'a> {
    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.rest().starts_with(pat)
    }

    /// 공백과 처리 명령을 건너뛴다.
    fn skip_misc(&mut self) {
        loop {
            let trimmed = self.rest().trim_start();
            self.pos = self.text.len() - trimmed.len();
            if self.starts_with("<?") {
                if let Some(end) = self.rest().find("?>") {
                    self.pos += end + 2;
                    continue;
                }
                break;
            }
            if self.starts_with("<!--") {
                if let Some(end) = self.rest().find("-->") {
                    self.pos += end + 3;
                    continue;
                }
                break;
            }
            if self.starts_with("<!") {
                if let Some(end) = self.rest().find('>') {
                    self.pos += end + 1;
                    continue;
                }
                break;
            }
            break;
        }
    }

    /// 이름 글자를 하나 읽는다.
    fn read_name(&mut self) -> String {
        let start = self.pos;
        while self.pos < self.text.len() {
            let ch = self.text[self.pos..].chars().next().unwrap_or('\0');
            if ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':') {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
        self.text[start..self.pos].to_string()
    }

    /// 요소 하나를 읽는다.
    fn read_element(&mut self) -> Option<XmlNode> {
        self.skip_misc();
        if !self.starts_with("<") || self.starts_with("</") {
            return None;
        }
        self.pos += 1;
        let name = self.read_name();
        if name.is_empty() {
            return None;
        }
        let mut node = XmlNode { name: name.clone(), ..Default::default() };
        // 속성 목록을 읽는다.
        loop {
            let trimmed = self.rest().trim_start();
            self.pos = self.text.len() - trimmed.len();
            if self.starts_with("/>") {
                self.pos += 2;
                return Some(node);
            }
            if self.starts_with(">") {
                self.pos += 1;
                break;
            }
            let attr_name = self.read_name();
            if attr_name.is_empty() {
                return None;
            }
            let rest = self.rest().trim_start();
            self.pos = self.text.len() - rest.len();
            if !self.starts_with("=") {
                node.attrs.push((attr_name, String::new()));
                continue;
            }
            self.pos += 1;
            let rest = self.rest().trim_start();
            self.pos = self.text.len() - rest.len();
            let quote = self.rest().chars().next()?;
            if quote != '"' && quote != '\'' {
                return None;
            }
            self.pos += quote.len_utf8();
            let end = self.rest().find(quote)?;
            let value = &self.rest()[..end];
            self.pos += end + quote.len_utf8();
            node.attrs.push((attr_name, xml_unescape(value)));
        }
        // 본문의 텍스트와 자식 요소를 읽는다.
        loop {
            if self.pos >= self.text.len() {
                break;
            }
            if self.starts_with("</") {
                self.pos += 2;
                let _ = self.read_name();
                if let Some(end) = self.rest().find('>') {
                    self.pos += end + 1;
                }
                break;
            }
            if self.starts_with("<") {
                let before = self.pos;
                if let Some(child) = self.read_element() {
                    node.children.push(child);
                    continue;
                }
                if self.pos == before {
                    break;
                }
                continue;
            }
            let next = self.rest().find('<').map(|p| self.pos + p).unwrap_or(self.text.len());
            node.text.push_str(&xml_unescape(&self.text[self.pos..next]));
            self.pos = next;
        }
        Some(node)
    }
}

/// XAR 항목의 종류이다.
#[derive(Debug, Clone, PartialEq)]
enum Kind {
    File,
    Directory,
    Symlink,
    Hardlink,
}

/// 힙에서 읽을 데이터의 위치와 인코딩을 보관한다.
#[derive(Debug, Clone)]
struct EntryState {
    path: String,
    kind: Kind,
    id: Option<String>,
    link_id: Option<String>,
    link_target: String,
    size: u64,
    comp_len: u64,
    offset: u64,
    encoding: String,
}

/// TOC XML을 순회해 항목 목록을 만든다.
fn collect_entries(node: &XmlNode, prefix: &str, heap_start: u64, out: &mut Vec<EntryState>) {
    for file in node.children.iter().filter(|c| c.name == "file") {
        let Some(name) = file.child_text("name") else { continue };
        let name = name.trim().to_string();
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
        let type_node = file.child("type");
        let type_text = type_node.map(|t| t.text.trim().to_string()).unwrap_or_else(|| "file".to_string());
        let kind = match type_text.as_str() {
            "directory" => Kind::Directory,
            "symlink" => Kind::Symlink,
            "hardlink" => Kind::Hardlink,
            _ => Kind::File,
        };
        let mut state = EntryState {
            path: path.clone(),
            kind,
            id: file.attr("id").map(|s| s.to_string()),
            link_id: type_node.and_then(|t| t.attr("link")).map(|s| s.to_string()),
            link_target: file.child_text("link").unwrap_or_default(),
            size: 0,
            comp_len: 0,
            offset: 0,
            encoding: "application/octet-stream".to_string(),
        };
        if let Some(data) = file.child("data") {
            state.offset = data.child_text("offset").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
            state.comp_len = data.child_text("length").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
            state.size = data.child_text("size").and_then(|v| v.trim().parse().ok()).unwrap_or(0);
            if let Some(enc) = data.child("encoding").and_then(|e| e.attr("style")) {
                state.encoding = enc.to_string();
            }
        }
        if state.kind == Kind::Symlink {
            state.size = state.link_target.len() as u64;
        }
        out.push(state);
        collect_entries(file, &path, heap_start, out);
    }
}

/// XAR 파일 전체를 읽어 항목 목록과 힙 시작 위치를 돌려준다.
fn parse_xar(data: &[u8]) -> Result<(Vec<EntryState>, u64)> {
    if data.len() < 28 || &data[0..4] != b"xar!" {
        return Err(Error::InvalidArchive("xar: 매직이 없다".into()));
    }
    let be16 = |off: usize| u16::from_be_bytes([data[off], data[off + 1]]) as usize;
    let be64 = |off: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&data[off..off + 8]);
        u64::from_be_bytes(b)
    };
    let header_size = be16(4);
    let toc_comp = be64(8) as usize;
    let toc_uncomp = be64(16) as usize;
    if header_size < 28 || header_size + toc_comp > data.len() {
        return Err(Error::InvalidArchive("xar: TOC 범위가 잘못됐다".into()));
    }
    let toc_raw = &data[header_size..header_size + toc_comp];
    let toc_bytes = if toc_comp == toc_uncomp {
        toc_raw.to_vec()
    } else {
        let mut decoder = bamarc_codec::zlib::ZlibDecoder::new(std::io::Cursor::new(toc_raw));
        let mut out = Vec::new();
        decoder.read_to_end(&mut out).map_err(|e| Error::Backend(format!("xar TOC 해제 실패: {e}")))?;
        out
    };
    let xml_text = String::from_utf8_lossy(&toc_bytes).into_owned();
    let mut parser = XmlParser { text: &xml_text, pos: 0 };
    let root = parser.read_element().ok_or_else(|| Error::InvalidArchive("xar: TOC XML을 읽지 못했다".to_string()))?;
    let toc_node = root.child("toc").unwrap_or(&root);
    let heap_start = (header_size + toc_comp) as u64;
    let mut entries = Vec::new();
    collect_entries(toc_node, "", heap_start, &mut entries);
    Ok((entries, heap_start))
}

/// 인코딩 이름에 따라 힙 데이터를 해제한다.
fn decode_heap(slice: &[u8], encoding: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match encoding {
        "application/octet-stream" | "" | "none" => out.extend_from_slice(slice),
        "application/x-gzip" => {
            // XAR의 x-gzip은 보통 zlib 스트림이다. 첫 바이트로 구분한다.
            if slice.len() >= 2 && slice[0] == 0x78 {
                bamarc_codec::zlib::ZlibDecoder::new(std::io::Cursor::new(slice))
                    .read_to_end(&mut out)
                    .map_err(|e| Error::Backend(format!("xar zlib 해제 실패: {e}")))?;
            } else {
                bamarc_codec::gzip::GzDecoder::new(std::io::Cursor::new(slice))
                    .read_to_end(&mut out)
                    .map_err(|e| Error::Backend(format!("xar gzip 해제 실패: {e}")))?;
            }
        }
        "application/x-bzip2" => {
            bamarc_codec::bzip2::BzDecoder::new(std::io::Cursor::new(slice))
                .read_to_end(&mut out)
                .map_err(|e| Error::Backend(format!("xar bzip2 해제 실패: {e}")))?;
        }
        "application/x-lzma" => {
            bamarc_codec::lzma::LzmaDecoder::new(std::io::Cursor::new(slice))
                .read_to_end(&mut out)
                .map_err(|e| Error::Backend(format!("xar lzma 해제 실패: {e}")))?;
        }
        "application/x-xz" => {
            bamarc_codec::xz::XzDecoder::new(std::io::Cursor::new(slice))
                .read_to_end(&mut out)
                .map_err(|e| Error::Backend(format!("xar xz 해제 실패: {e}")))?;
        }
        other => return Err(Error::UnsupportedMethod(format!("xar: 알 수 없는 인코딩 {other}"))),
    }
    Ok(out)
}

/// 항목 하나의 실제 내용을 구한다. 하드링크는 대상 항목을 따라간다.
fn entry_content(data: &[u8], heap_start: u64, entries: &[EntryState], index: usize, depth: u32) -> Result<Vec<u8>> {
    if depth > 8 {
        return Err(Error::InvalidArchive("xar: 하드링크 고리가 있다".into()));
    }
    let state = &entries[index];
    match state.kind {
        Kind::Symlink => Ok(state.link_target.clone().into_bytes()),
        Kind::Hardlink if state.comp_len > 0 => {
            // 데이터가 실린 하드링크는 원본 항목이라 자기 데이터를 읽는다.
            let start = (heap_start + state.offset) as usize;
            let end = start.checked_add(state.comp_len as usize)
                .filter(|e| *e <= data.len())
                .ok_or_else(|| Error::InvalidArchive("xar: 힙 범위가 잘못됐다".to_string()))?;
            decode_heap(&data[start..end], &state.encoding)
        }
        Kind::Hardlink => {
            let target_id = state.link_id.as_deref().unwrap_or("");
            let target = entries.iter().position(|e| e.id.as_deref() == Some(target_id))
                .ok_or_else(|| Error::InvalidArchive("xar: 하드링크 대상이 없다".to_string()))?;
            entry_content(data, heap_start, entries, target, depth + 1)
        }
        Kind::Directory => Ok(Vec::new()),
        Kind::File => {
            let start = (heap_start + state.offset) as usize;
            let end = start.checked_add(state.comp_len as usize)
                .filter(|e| *e <= data.len())
                .ok_or_else(|| Error::InvalidArchive("xar: 힙 범위가 잘못됐다".to_string()))?;
            if state.comp_len == 0 {
                return Ok(Vec::new());
            }
            decode_heap(&data[start..end], &state.encoding)
        }
    }
}

/// 항목 목록을 공개 Entry 값으로 바꾼다.
fn to_entries(states: &[EntryState]) -> Vec<Entry> {
    states.iter().map(|s| Entry {
        path: PathBuf::from(&s.path),
        size: s.size,
        compressed_size: s.comp_len,
        is_dir: s.kind == Kind::Directory,
        crc32: None,
        encrypted: false,
    }).collect()
}

/// 생성 시 파일을 담는 트리 노드이다.
#[derive(Default)]
struct TreeNode {
    children: BTreeMap<String, TreeNode>,
    heap_offset: u64,
    heap_length: u64,
    raw_size: u64,
    encoding: &'static str,
    is_file: bool,
}

/// 트리에 파일 하나를 넣는다.
fn tree_insert(root: &mut TreeNode, arcname: &str, offset: u64, length: u64, size: u64, encoding: &'static str) {
    let parts: Vec<&str> = arcname.split('/').filter(|p| !p.is_empty()).collect();
    let mut node = root;
    for part in &parts {
        node = node.children.entry((*part).to_string()).or_default();
    }
    node.heap_offset = offset;
    node.heap_length = length;
    node.raw_size = size;
    node.encoding = encoding;
    node.is_file = true;
}

/// 트리를 TOC XML로 쓴다.
fn write_tree_xml(node: &TreeNode, out: &mut String, next_id: &mut u64) {
    // out은 파일 요소들을 담는 버퍼이다.
    for (name, child) in &node.children {
        let id = *next_id;
        *next_id += 1;
        if child.is_file {
            out.push_str(&format!(
                "<file id=\"{id}\"><data><length>{}</length><offset>{}</offset><size>{}</size><encoding style=\"{}\"/></data><type>file</type><name>{}</name>",
                child.heap_length, child.heap_offset, child.raw_size, child.encoding, xml_escape(name)
            ));
            if !child.children.is_empty() {
                write_tree_xml(child, out, next_id);
            }
            out.push_str("</file>\n");
        } else {
            out.push_str(&format!("<file id=\"{id}\"><type>directory</type><name>{}</name>", xml_escape(name)));
            write_tree_xml(child, out, next_id);
            out.push_str("</file>\n");
        }
    }
}

/// XAR 백엔드이다.
pub struct XarBackend;

impl ArchiveBackend for XarBackend {
    fn id(&self) -> &'static str {
        "xar"
    }

    fn create(&self, output: &Path, inputs: &[PathBuf], options: &Options) -> Result<()> {
        options.check_cancel()?;
        let collected = collect_inputs(inputs)?;
        // 힙을 먼저 만들고 각 파일의 오프셋을 기록한다.
        let mut heap: Vec<u8> = Vec::new();
        let mut root = TreeNode::default();
        for (source, arcname) in &collected {
            options.check_cancel()?;
            let content = std::fs::read(source)?;
            let offset = heap.len() as u64;
            let (encoding, stored): (&'static str, Vec<u8>) = if content.is_empty() {
                ("application/octet-stream", Vec::new())
            } else {
                let mut encoder = bamarc_codec::zlib::ZlibEncoder::new(Vec::new(), 6);
                encoder.write_all(&content).map_err(|e| Error::Backend(format!("xar 압축 실패: {e}")))?;
                let encoded = encoder.finish().map_err(|e| Error::Backend(format!("xar 압축 실패: {e}")))?;
                if encoded.len() < content.len() {
                    ("application/x-gzip", encoded)
                } else {
                    ("application/octet-stream", content.clone())
                }
            };
            let length = stored.len() as u64;
            heap.extend_from_slice(&stored);
            tree_insert(&mut root, arcname, offset, length, content.len() as u64, encoding);
        }
        // TOC XML을 만든다.
        let mut files_xml = String::new();
        let mut next_id = 1u64;
        write_tree_xml(&root, &mut files_xml, &mut next_id);
        let toc_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<xar>\n<toc>\n{files_xml}</toc>\n</xar>\n"
        );
        let mut toc_encoder = bamarc_codec::zlib::ZlibEncoder::new(Vec::new(), 6);
        toc_encoder.write_all(toc_xml.as_bytes()).map_err(|e| Error::Backend(format!("xar TOC 압축 실패: {e}")))?;
        let toc_comp = toc_encoder.finish().map_err(|e| Error::Backend(format!("xar TOC 압축 실패: {e}")))?;

        // 28바이트 헤더를 쓴다.
        let mut header = Vec::with_capacity(28);
        header.extend_from_slice(b"xar!");
        header.extend_from_slice(&28u16.to_be_bytes());
        header.extend_from_slice(&1u16.to_be_bytes());
        header.extend_from_slice(&(toc_comp.len() as u64).to_be_bytes());
        header.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes());
        header.extend_from_slice(&0u32.to_be_bytes());

        ensure_parent(output)?;
        let mut file = File::create(output)?;
        file.write_all(&header)?;
        file.write_all(&toc_comp)?;
        file.write_all(&heap)?;
        Ok(())
    }

    fn extract(&self, archive: &Path, destination: &Path, options: &Options) -> Result<Vec<Entry>> {
        options.check_cancel()?;
        let data = std::fs::read(archive)?;
        let (states, heap_start) = parse_xar(&data)?;
        std::fs::create_dir_all(destination)?;
        let mut total = 0u64;
        let mut result = Vec::new();
        for (index, state) in states.iter().enumerate() {
            options.check_cancel()?;
            let relative = crate::common::entry_path(&state.path)?;
            let entry = Entry {
                path: relative.clone(),
                size: state.size,
                compressed_size: state.comp_len,
                is_dir: state.kind == Kind::Directory,
                crc32: None,
                encrypted: false,
            };
            enforce_limits(&entry, &mut total, options)?;
            if options.limits.max_entries > 0 && result.len() >= options.limits.max_entries {
                return Err(Error::LimitExceeded("too many entries".into()));
            }
            result.push(entry);
            let target = safe_join(destination, &crate::common::sanitize_rel_path(&relative))?;
            if state.kind == Kind::Directory {
                std::fs::create_dir_all(&target)?;
                continue;
            }
            // 심볼릭 링크는 대상 경로를 담은 파일로 쓴다.
            let content = entry_content(&data, heap_start, &states, index, 0)?;
            ensure_parent(&target)?;
            File::create(&target)?.write_all(&content)?;
        }
        Ok(result)
    }

    fn list(&self, archive: &Path, _options: &Options) -> Result<Vec<Entry>> {
        let data = std::fs::read(archive)?;
        let (states, _heap_start) = parse_xar(&data)?;
        Ok(to_entries(&states))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_then_extract_round_trip() {
        let base = std::env::temp_dir().join(format!("bamarclib-xar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let in_dir = base.join("in");
        std::fs::create_dir_all(in_dir.join("sub")).unwrap();
        std::fs::write(in_dir.join("hello.txt"), b"hello xar world").unwrap();
        std::fs::write(in_dir.join("sub/data.bin"), b"adapter data payload").unwrap();
        let archive = base.join("test.xar");
        // collect_inputs에 넘길 입력은 파일과 하위 폴더이다.
        let inputs = vec![in_dir.join("hello.txt"), in_dir.join("sub")];
        XarBackend.create(&archive, &inputs, &Options::default()).unwrap();
        let listed = XarBackend.list(&archive, &Options::default()).unwrap();
        assert!(listed.iter().any(|e| e.path.to_string_lossy().ends_with("hello.txt")), "{listed:?}");
        let out_dir = base.join("out");
        XarBackend.extract(&archive, &out_dir, &Options::default()).unwrap();
        assert_eq!(std::fs::read(out_dir.join("hello.txt")).unwrap(), b"hello xar world");
        // 입력 수집 규칙상 폴더 인자는 내용이 루트로 평탄해진다.
        assert_eq!(std::fs::read(out_dir.join("data.bin")).unwrap(), b"adapter data payload");
        let _ = std::fs::remove_dir_all(&base);
    }
}