//! NSIS installer reader.
//!
//! Format reference: 7-Zip's NsisIn.cpp / NsisDecode.cpp (also the NSIS
//! exehead `fileform.c` behaviour they mirror).
//!
//! Layout: an optional PE stub, then at a 512-byte aligned offset a
//! 28-byte firstheader (flags, signature EF BE AD DE + "NullsoftInst",
//! header size, archive size).  What follows is either
//!  * solid: one compressed stream holding
//!    `[u32 header_size][header][data items...]`, each data item being
//!    `[u32 unpack_size][bytes]`, or
//!  * non-solid: the header as its own length-prefixed item
//!    (`[u32 len|0x80000000][compressed bytes]`, or stored when the
//!    length equals the header size), followed by one length-prefixed
//!    item per file at offsets recorded in the instructions.
//!
//! The decompressed header is: `[u32 flags][8 block headers]
//! [params ...][pages][sections][entries][strings][lang tables]...`
//! Block headers are `(offset,num)` pairs (8 bytes; 12 bytes for the
//! 64-bit/NSIS-BI layout where the high word of the offset is zero).
//! Index 2 = instruction entries (`[u32 opcode][6*u32 params]`),
//! 3 = strings, 4 = language tables.
//!
//! Compression is recognised from the first bytes after the
//! firstheader (7-Zip `Open2`): stored header when the first dword
//! equals the header size, solid/non-solid raw DEFLATE, solid/
//! non-solid NSIS-variant bzip2 (no `BZh` header/crc, single-byte
//! `0x31` block markers, `0x17` end marker, no per-block randomised
//! bit), and solid/non-solid raw LZMA1 (5 property bytes, optional
//! filter-flag byte before them in the 7-Zip-installer variant).
//!
//! File list reconstruction follows 7-Zip's `ReadEntries`: only
//! `EW_CREATEDIR` with `params[1] != 0` (SetOutPath) changes the
//! current output prefix, `EW_ASSIGNVAR` to the special `$_OUTDIR`
//! variable saves the prefix, `EW_EXTRACTFILE` (File) and
//! `EW_WRITEUNINSTALLER` create items, a following
//! `EW_SETFILEATTRIBUTES` for the same name sets attributes, and
//! the `FileOpen(...,CREATE_ALWAYS,GENERIC_WRITE)`/`FileClose`
//! pair creates an empty file.  `$INSTDIR\` is stripped from the
//! resulting path.  NSIS string escapes (32-bit var/shell/lang
//! codes in ANSI, 16-bit codes in Unicode NSIS-3/Park) are expanded
//! to `$VAR` / `$SHELL` placeholders the way 7-Zip prints them.
//!
//! NSIS-2/Park DEFLATE stored blocks omit the NLEN complement
//! (7-Zip's `IsNsisDeflate` mode); NSIS-3 uses standard DEFLATE.
//! We try the mode implied by the detected NSIS type first and the
//! other mode on failure, validating by output length / the solid
//! header-size dword, so both encoders are accepted.
//!
//! Explicitly unsupported (errors, never silent empty results):
//! compressed blocks in a
//! stored-header (Copy) archive, and anything whose header cannot
//! be located/decoded/parsed.  Per-file failures are stored and
//! reported when that entry is read.  ANSI strings are decoded as
//! Windows-1252; DBCS code pages will mangle non-ASCII names.
//! The appended archive CRC at the end of the firstheader-sized
//! area is not verified (7-Zip does not verify it either, and its
//! coverage starts at file offset 512, not at the archive start).
//! LZMA streams are assumed to carry the end-of-payload marker
//! (7-Zip decodes them with unknown output size the same way);
//! markerless LZMA items would need a known unpack size.
//!
//! Parsing is eager: `new()` reads the whole input, decodes the
//! solid stream / every non-solid block that is referenced, and
//! keeps the results in memory.

use std::io::{Read, Seek, Write};

#[cfg(feature = "lzma")]
use crate::codec::lzma::{decode_raw, LzmaParams};
use crate::codec::CompressionMethod;
use crate::entry::EntryKind;
use crate::error::{Error, Result};
use crate::format::{Format, FormatReader};
use crate::metadata::{ArchiveMetadata, EntryMetadata, FileTimes, Permissions};

pub struct NsisReader<R: Read + Seek> {
    _phantom: std::marker::PhantomData<R>,
    meta: ArchiveMetadata,
    entries: Vec<ParsedEntry>,
    current: Option<usize>,
    cursor: usize,
    finished: bool,
}

struct ParsedEntry {
    meta: EntryMetadata,
    data: EntryData,
}

enum EntryData {
    Bytes(Vec<u8>),
    Err {
        msg: String,
        codec: Option<&'static str>,
    },
}

const SIGNATURE: [u8; 16] = [
    0xEF, 0xBE, 0xAD, 0xDE, b'N', b'u', b'l', b'l', b's', b'o', b'f', b't', b'I', b'n', b's', b't',
];

const MASK_COMPRESSED: u32 = 1 << 31;

// Command ids in the "main" (NSIS-3 Unicode, no log) layout.
const EW_NOP: u32 = 2;
const EW_SETFILEATTRIBUTES: u32 = 10;
const EW_CREATEDIR: u32 = 11;
const EW_EXTRACTFILE: u32 = 20;
const EW_ASSIGNVAR: u32 = 25;
const EW_FCLOSE: u32 = 54;
const EW_FOPEN: u32 = 55;
const EW_WRITEUNINSTALLER: u32 = 62;
const EW_SECTIONSET: u32 = 63;
const EW_GETOSINFO: u32 = 65;
const EW_RESERVEDOPCODE: u32 = 66;
const EW_FPUTWS: u32 = 68;
const EW_FGETWS: u32 = 69;
const EW_LOG: u32 = 70;
const EW_FINDPROC: u32 = 71;
const EW_GETFONTVERSION: u32 = 72;
const EW_GETFONTNAME: u32 = 73;
const EW_REGISTERDLL: u32 = 44;
const EW_FSEEK: u32 = 58;
const NUM_CMDS: u32 = 74;

// Parameter counts per command, main-layout order (7-Zip `k_Commands`).
const CMD_PARAMS: [u8; NUM_CMDS as usize] = [
    0, 0, 1, 1, 0, 2, 6, 1, 0, 2, 2, 3, 3, 4, 4, 2, 4, 3, 2, 2, 6, 2, 6, 2, 2, 4, 5, 3, 6, 4, 4, 6,
    5, 6, 3, 3, 2, 4, 5, 4, 6, 3, 3, 4, 6, 6, 4, 1, 5, 4, 5, 6, 5, 5, 1, 4, 3, 4, 4, 1, 2, 3, 4, 5,
    4, 6, 2, 1, 4, 4, 2, 2, 2, 2,
];

// Special variables (indices >= 20).
const VAR_INSTDIR: u32 = 21;
const VAR_OUTDIR: u32 = 22;
const VAR_EXEDIR: u32 = 23;
const VAR_TEMP: u32 = 25;
const VAR_PLUGINSDIR: u32 = 26;
const VAR_EXEPATH: u32 = 27;
const VAR_SPEC_OUTDIR_225: u32 = 29;
const VAR_SPEC_OUTDIR: u32 = 31;
const VAR_STRINGS: [&str; 12] = [
    "CMDLINE",
    "INSTDIR",
    "OUTDIR",
    "EXEDIR",
    "LANGUAGE",
    "TEMP",
    "PLUGINSDIR",
    "EXEPATH",
    "EXEFILE",
    "HWNDPARENT",
    "_CLICK",
    "_OUTDIR",
];

const SHELL_STRINGS: [Option<&str>; 62] = [
    Some("DESKTOP"),
    Some("INTERNET"),
    Some("SMPROGRAMS"),
    Some("CONTROLS"),
    Some("PRINTERS"),
    Some("DOCUMENTS"),
    Some("FAVORITES"),
    Some("SMSTARTUP"),
    Some("RECENT"),
    Some("SENDTO"),
    Some("BITBUCKET"),
    Some("STARTMENU"),
    None,
    Some("MUSIC"),
    Some("VIDEOS"),
    None,
    Some("DESKTOP"),
    Some("DRIVES"),
    Some("NETWORK"),
    Some("NETHOOD"),
    Some("FONTS"),
    Some("TEMPLATES"),
    Some("STARTMENU"),
    Some("SMPROGRAMS"),
    Some("SMSTARTUP"),
    Some("DESKTOP"),
    Some("APPDATA"),
    Some("PRINTHOOD"),
    Some("LOCALAPPDATA"),
    Some("ALTSTARTUP"),
    Some("ALTSTARTUP"),
    Some("FAVORITES"),
    Some("INTERNET_CACHE"),
    Some("COOKIES"),
    Some("HISTORY"),
    Some("APPDATA"),
    Some("WINDIR"),
    Some("SYSDIR"),
    Some("PROGRAM_FILES"),
    Some("PICTURES"),
    Some("PROFILE"),
    Some("SYSTEMX86"),
    Some("PROGRAM_FILESX86"),
    Some("PROGRAM_FILES_COMMON"),
    Some("PROGRAM_FILES_COMMONX8"),
    Some("TEMPLATES"),
    Some("DOCUMENTS"),
    Some("ADMINTOOLS"),
    Some("ADMINTOOLS"),
    Some("CONNECTIONS"),
    None,
    None,
    None,
    Some("MUSIC"),
    Some("PICTURES"),
    Some("VIDEOS"),
    Some("RESOURCES"),
    Some("RESOURCES_LOCALIZED"),
    Some("COMMON_OEM_LINKS"),
    Some("CDBURN_AREA"),
    None,
    Some("COMPUTERSNEARME"),
];

// NSIS-3 / Park escape codes.
const NS3_SHELL: u32 = 2;
const NS3_VAR: u32 = 3;
const NS3_SKIP: u32 = 4;
const PARK_SKIP: u32 = 0xE000;
const PARK_VAR: u32 = 0xE001;
const PARK_SHELL: u32 = 0xE002;
const PARK_LANG: u32 = 0xE003;

const CMD_SIZE: usize = 28;
const MAX_HEADER: usize = 512 * 1024 * 1024;
const MAX_OUT: usize = 1 << 31;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Method {
    Copy,
    Deflate,
    Bzip2,
    Lzma,
}

impl Method {
    fn compression(self) -> CompressionMethod {
        match self {
            Method::Copy => CompressionMethod::Store,
            Method::Deflate => CompressionMethod::Deflate,
            Method::Bzip2 => CompressionMethod::BZip2,
            Method::Lzma => CompressionMethod::Lzma,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum NsisKind {
    Nsis2 = 0,
    Nsis3 = 1,
    Park1 = 2,
    Park2 = 3,
    Park3 = 4,
}

fn is_park(k: NsisKind) -> bool {
    k >= NsisKind::Park1
}

fn u16le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}
fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn u32_at(b: &[u8], off: usize) -> u32 {
    u32le(&b[off..off + 4])
}

fn filetime_to_unix(ft: u64) -> i64 {
    if ft == 0 {
        0
    } else {
        (ft / 10_000_000) as i64 - 11_644_473_600
    }
}

// ---------------------------------------------------------------------------
// NSIS string table
// ---------------------------------------------------------------------------

struct StringCtx<'a> {
    header: &'a [u8],
    strings_off: usize,
    num_chars: usize,
    is_unicode: bool,
}

impl<'a> StringCtx<'a> {
    fn byte(&self, i: usize) -> u8 {
        self.header.get(self.strings_off + i).copied().unwrap_or(0)
    }
    fn unit(&self, i: usize) -> u16 {
        let o = self.strings_off + i * 2;
        if o + 1 < self.header.len() {
            u16le(&self.header[o..o + 2])
        } else {
            0
        }
    }
    fn char_at(&self, i: usize) -> u32 {
        if self.is_unicode {
            self.unit(i) as u32
        } else {
            self.byte(i) as u32
        }
    }

    // Index of the variable a string starts with, if any.
    fn get_var_index(&self, pos: u32, kind65: NsisKind) -> Option<u32> {
        let pos = pos as usize;
        if pos >= self.num_chars {
            return None;
        }
        if self.is_unicode {
            if self.num_chars - pos < 2 {
                return None;
            }
            let code = self.unit(pos) as u32;
            let n = self.unit(pos + 1) as u32;
            if n == 0 {
                return None;
            }
            if is_park(kind65) {
                if code != PARK_VAR {
                    return None;
                }
                return Some(n & 0x7FFF);
            }
            if code != NS3_VAR {
                return None;
            }
            return Some((n & 0x7F) | (((n >> 8) & 0x7F) << 7));
        }
        if self.num_chars - pos < 3 {
            return None;
        }
        let c = self.byte(pos);
        let want = if kind65 == NsisKind::Nsis3 {
            NS3_VAR as u8
        } else {
            253
        };
        if c != want {
            return None;
        }
        let c0 = self.byte(pos + 1);
        let c1 = self.byte(pos + 2);
        if c0 == 0 || c1 == 0 {
            return None;
        }
        Some((c0 as u32 & 0x7F) | (((c1 as u32) & 0x7F) << 7))
    }

    // As above plus the character offset just past the escape.
    fn get_var_index_offset(&self, pos: u32, kind65: NsisKind) -> Option<(u32, usize)> {
        let idx = self.get_var_index(pos, kind65)?;
        Some((idx, if self.is_unicode { 2 } else { 3 }))
    }

    fn get_var_index_finished(&self, pos: u32, kind65: NsisKind, end: u32) -> Option<(u32, usize)> {
        let (idx, _) = self.get_var_index_offset(pos, kind65)?;
        let pos = pos as usize;
        let term_pos = pos + if self.is_unicode { 2 } else { 3 };
        if term_pos >= self.num_chars || self.char_at(term_pos) != end {
            return None;
        }
        let res_off = if self.is_unicode { 3 } else { 4 };
        Some((idx, res_off))
    }

    fn is_var_str(&self, pos: u32, kind65: NsisKind, var: u32) -> bool {
        matches!(self.get_var_index_finished(pos, kind65, 0), Some((idx, _)) if idx == var)
    }

    fn is_good_string(&self, param: u32) -> bool {
        let param_i = param as i32;
        if param_i < 0 || (param as usize) >= self.num_chars {
            return false;
        }
        if param == 0 {
            return true;
        }
        let c = self.char_at(param as usize - 1);
        c == 0 || c == '\\' as u32
    }

    fn are_strings_equal(&self, p1: u32, p2: u32) -> bool {
        if (p1 as usize) >= self.num_chars || (p2 as usize) >= self.num_chars {
            return false;
        }
        let (mut a, mut b) = (p1 as usize, p2 as usize);
        loop {
            let (ca, cb) = (self.char_at(a), self.char_at(b));
            if ca != cb {
                return false;
            }
            if ca == 0 {
                return true;
            }
            a += 1;
            b += 1;
            if a >= self.num_chars || b >= self.num_chars {
                return false;
            }
        }
    }

    fn is_absolute_path_var(&self, pos: u32, kind65: NsisKind) -> bool {
        matches!(
            self.get_var_index(pos, kind65),
            Some(VAR_INSTDIR) | Some(VAR_EXEDIR) | Some(VAR_TEMP) | Some(VAR_PLUGINSDIR)
        )
    }

    fn direct_string(&self, pos: u32) -> String {
        let pos = pos as usize;
        if self.is_unicode {
            let mut units = Vec::new();
            let mut i = pos;
            while i < self.num_chars {
                let u = self.unit(i);
                if u == 0 {
                    break;
                }
                units.push(u);
                i += 1;
            }
            String::from_utf16_lossy(&units)
        } else {
            let mut bytes = Vec::new();
            let mut i = pos;
            while i < self.num_chars {
                let b = self.byte(i);
                if b == 0 {
                    break;
                }
                bytes.push(b);
                i += 1;
            }
            crate::util::decode_windows1252(&bytes)
        }
    }

    fn direct_equal(&self, pos: u32, s: &str) -> bool {
        self.direct_string(pos) == s
    }

    fn shell_string(&self, i1: u32, i2: u32) -> String {
        if i1 & 0x80 != 0 {
            let offset = i1 & 0x3F;
            let id = if self.direct_equal(offset, "ProgramFilesDir") {
                0
            } else if self.direct_equal(offset, "CommonFilesDir") {
                1
            } else {
                -1
            };
            let mut s = match id {
                0 => "$PROGRAMFILES".to_string(),
                1 => "$COMMONFILES".to_string(),
                _ => "$_ERROR_UNSUPPORTED_VALUE_REGISTRY_".to_string(),
            };
            if i1 & 0x40 != 0 {
                s += "64";
            }
            if id < 0 {
                s.push('(');
                s += &self.direct_string(offset);
                s.push(')');
            }
            return s;
        }
        let mut s = "$".to_string();
        if let Some(Some(name)) = SHELL_STRINGS.get(i1 as usize) {
            s += name;
            return s;
        }
        if let Some(Some(name)) = SHELL_STRINGS.get(i2 as usize) {
            s += name;
            return s;
        }
        s += &format!("_ERROR_UNSUPPORTED_SHELL_[{},{}]", i1, i2);
        s
    }

    // Expand the NSIS string at `pos` (a signed string-table offset,
    // negative = language string), 7-Zip `ReadString2_Raw` style.
    fn read_string_raw(&self, pos: u32, kind65: NsisKind, is200: bool, is225: bool) -> String {
        if (pos as i32) < 0 {
            let id = (-((pos as i32) + 1)) as u32;
            return format!("$(LSTR_{})", id);
        }
        if (pos as usize) >= self.num_chars {
            return "$_ERROR_STR_".to_string();
        }
        let var_str = |idx: u32| -> String {
            if idx < 20 {
                if idx >= 10 {
                    format!("$R{}", idx - 10)
                } else {
                    format!("${}", idx)
                }
            } else {
                let num_internal: u32 = if is200 {
                    29
                } else if is225 {
                    30
                } else {
                    32
                };
                if idx < num_internal {
                    let mut i = idx;
                    if is225 && i >= VAR_EXEPATH {
                        i += 2;
                    }
                    match VAR_STRINGS.get((i - 20) as usize) {
                        Some(name) => format!("${}", name),
                        None => format!("$_${}_", idx - num_internal),
                    }
                } else {
                    format!("$_${}_", idx - num_internal)
                }
            }
        };
        let lang_str = |id: u32| format!("$(LSTR_{})", id);

        if self.is_unicode {
            let mut out: Vec<u16> = Vec::new();
            let mut i = pos as usize;
            if is_park(kind65) {
                loop {
                    if i >= self.num_chars {
                        break;
                    }
                    let mut c = self.unit(i) as u32;
                    i += 1;
                    if c == 0 {
                        break;
                    }
                    if c < 0x80 {
                        out.push(c as u16);
                        continue;
                    }
                    if (PARK_SKIP..=PARK_LANG).contains(&c) {
                        if i >= self.num_chars {
                            break;
                        }
                        let n = self.unit(i) as u32;
                        i += 1;
                        if n == 0 {
                            break;
                        }
                        if c != PARK_SKIP {
                            let s = if c == PARK_SHELL {
                                self.shell_string(n & 0xFF, n >> 8)
                            } else if c == PARK_VAR {
                                var_str(n & 0x7FFF)
                            } else {
                                lang_str(n & 0x7FFF)
                            };
                            out.extend(s.encode_utf16());
                            continue;
                        }
                        c = n;
                    }
                    out.push(c as u16);
                }
            } else {
                loop {
                    if i >= self.num_chars {
                        break;
                    }
                    let c = self.unit(i) as u32;
                    i += 1;
                    if c > NS3_SKIP {
                        out.push(c as u16);
                        continue;
                    }
                    if c == 0 {
                        break;
                    }
                    if i >= self.num_chars {
                        break;
                    }
                    let n = self.unit(i) as u32;
                    i += 1;
                    if n == 0 {
                        break;
                    }
                    if c == NS3_SKIP {
                        out.push(n as u16);
                        continue;
                    }
                    let s = if c == NS3_SHELL {
                        self.shell_string(n & 0xFF, n >> 8)
                    } else {
                        let nn = (n & 0x7F) | (((n >> 8) & 0x7F) << 7);
                        if c == NS3_VAR {
                            var_str(nn)
                        } else {
                            lang_str(nn)
                        }
                    };
                    out.extend(s.encode_utf16());
                }
            }
            String::from_utf16_lossy(&out)
        } else {
            let mut out: Vec<u8> = Vec::new();
            let mut i = pos as usize;
            if kind65 != NsisKind::Nsis3 {
                // Old ANSI escapes: 252 skip, 253 var, 254 shell, 255 lang.
                loop {
                    if i >= self.num_chars {
                        break;
                    }
                    let mut c = self.byte(i);
                    i += 1;
                    if c == 0 {
                        break;
                    }
                    if c >= 252 {
                        if i >= self.num_chars {
                            break;
                        }
                        let c0 = self.byte(i);
                        i += 1;
                        if c0 == 0 {
                            break;
                        }
                        if c != 252 {
                            if i >= self.num_chars {
                                break;
                            }
                            let c1 = self.byte(i);
                            i += 1;
                            if c1 == 0 {
                                break;
                            }
                            let s = if c == 254 {
                                self.shell_string(c0 as u32, c1 as u32)
                            } else {
                                let n = (c0 as u32 & 0x7F) | (((c1 as u32) & 0x7F) << 7);
                                if c == 253 {
                                    var_str(n)
                                } else {
                                    lang_str(n)
                                }
                            };
                            out.extend_from_slice(s.as_bytes());
                            continue;
                        }
                        c = c0;
                    }
                    out.push(c);
                }
            } else {
                loop {
                    if i >= self.num_chars {
                        break;
                    }
                    let mut c = self.byte(i);
                    i += 1;
                    if (c as u32) <= NS3_SKIP {
                        if c == 0 {
                            break;
                        }
                        if i >= self.num_chars {
                            break;
                        }
                        let c0 = self.byte(i);
                        i += 1;
                        if c0 == 0 {
                            break;
                        }
                        if c as u32 != NS3_SKIP {
                            if i >= self.num_chars {
                                break;
                            }
                            let c1 = self.byte(i);
                            i += 1;
                            if c1 == 0 {
                                break;
                            }
                            let s = if c as u32 == NS3_SHELL {
                                self.shell_string(c0 as u32, c1 as u32)
                            } else {
                                let n = (c0 as u32 & 0x7F) | (((c1 as u32) & 0x7F) << 7);
                                if c as u32 == NS3_VAR {
                                    var_str(n)
                                } else {
                                    lang_str(n)
                                }
                            };
                            out.extend_from_slice(s.as_bytes());
                            continue;
                        }
                        c = c0;
                    }
                    out.push(c);
                }
            }
            crate::util::decode_windows1252(&out)
        }
    }
}

// ---------------------------------------------------------------------------
// Command-id translation and NSIS-type detection (7-Zip GetCmd/DetectNsisType)
// ---------------------------------------------------------------------------

fn get_cmd(a: u32, kind65: NsisKind, log_enabled: bool, is_unicode: bool) -> u32 {
    if !is_park(kind65) {
        if !log_enabled {
            return a;
        }
        if a < EW_SECTIONSET {
            return a;
        }
        if a == EW_SECTIONSET {
            return EW_LOG;
        }
        return a - 1;
    }
    if a < EW_REGISTERDLL {
        return a;
    }
    let mut a = a as i64;
    if kind65 >= NsisKind::Park2 {
        if a == EW_REGISTERDLL as i64 {
            return EW_GETFONTVERSION;
        }
        a -= 1;
    }
    if kind65 >= NsisKind::Park3 {
        if a == EW_REGISTERDLL as i64 {
            return EW_GETFONTNAME;
        }
        a -= 1;
    }
    if a >= EW_FSEEK as i64 {
        if is_unicode {
            if a == EW_FSEEK as i64 {
                return EW_FPUTWS;
            }
            if a == EW_FSEEK as i64 + 1 {
                return EW_FGETWS;
            }
            a -= 2;
        }
        if a >= EW_SECTIONSET as i64 && log_enabled {
            if a == EW_SECTIONSET as i64 {
                return EW_LOG;
            }
            a -= 1;
        }
        if a == EW_FPUTWS as i64 {
            return EW_FINDPROC;
        }
    }
    if a < 0 {
        0
    } else {
        a as u32
    }
}

struct Cmd {
    raw: u32,
    params: [u32; 6],
}

fn find_bad_cmd(cmds: &[Cmd], kind65: NsisKind, log_enabled: bool, is_unicode: bool) -> i32 {
    let mut bad: i32 = -1;
    for cmd in cmds {
        let id = get_cmd(cmd.raw, kind65, log_enabled, is_unicode);
        if id >= NUM_CMDS {
            continue;
        }
        let mut is_bad = false;
        if kind65 == NsisKind::Nsis3 {
            if id == EW_RESERVEDOPCODE {
                is_bad = true;
            }
        } else if id == EW_RESERVEDOPCODE || id == EW_GETOSINFO {
            is_bad = true;
        }
        let mut i = 6usize;
        loop {
            if i == 0 || cmd.params[i - 1] != 0 {
                break;
            }
            i -= 1;
        }
        if id == EW_FINDPROC && i == 0 {
            is_bad = true;
        }
        if (CMD_PARAMS[id as usize] as usize) < i {
            is_bad = true;
        }
        if is_bad && (bad < 0 || (id as i32) < bad) {
            bad = id as i32;
        }
    }
    bad
}

struct Detect {
    kind65: NsisKind,
    is200: bool,
    is225: bool,
    log_enabled: bool,
    bad_cmd: i32,
}

fn detect_type(ctx: &StringCtx, cmds: &[Cmd]) -> Detect {
    let mut kind65 = NsisKind::Nsis2;
    let mut strong_nsis3 = false;
    let mut strong_park = false;
    let mut is200 = false;
    let mut is225 = false;
    let mut log_enabled = false;

    if ctx.num_chars > 2 {
        if ctx.is_unicode {
            let num = ctx.num_chars - 2;
            for i in 0..num {
                if ctx.unit(i) == 0 {
                    let c2 = ctx.unit(i + 1) as u32;
                    if c2 == NS3_VAR
                        && i + 2 < ctx.num_chars
                        && (ctx.unit(i + 2) & 0x8080) == 0x8080
                    {
                        kind65 = NsisKind::Nsis3;
                        strong_nsis3 = true;
                        break;
                    }
                }
            }
            if !strong_nsis3 {
                kind65 = NsisKind::Park1;
                strong_park = true;
            }
        } else {
            let num = ctx.num_chars - 2;
            for i in 0..num {
                if ctx.byte(i) == 0 {
                    let c2 = ctx.byte(i + 1);
                    if c2 as u32 == NS3_VAR && (ctx.byte(i + 2) & 0x80) != 0 {
                        kind65 = NsisKind::Nsis3;
                        strong_nsis3 = true;
                        break;
                    }
                }
            }
        }
    }

    if kind65 == NsisKind::Nsis2 && !ctx.is_unicode {
        for cmd in cmds {
            let id = get_cmd(cmd.raw, kind65, log_enabled, ctx.is_unicode);
            if id != 35 && id != EW_ASSIGNVAR {
                continue;
            }
            if id == 35 {
                // EW_GETDLGITEM
                if ctx.is_var_str(cmd.params[1], kind65, 27) {
                    is225 = true;
                    if cmd.params[0] == VAR_SPEC_OUTDIR_225 {
                        is200 = true;
                        break;
                    }
                }
            } else if cmd.params[0] == VAR_SPEC_OUTDIR_225
                && cmd.params[2] == 0
                && cmd.params[3] == 0
                && ctx.is_var_str(cmd.params[1], kind65, VAR_OUTDIR)
            {
                is225 = true;
            }
        }
    }

    let mut park_detected = false;
    if !strong_nsis3 && !is225 && !is200 {
        let mut mask: u32 = 0;
        let num_insert_max = if ctx.is_unicode { 4 } else { 2 };
        for cmd in cmds {
            let raw = cmd.raw;
            if raw < EW_WRITEUNINSTALLER || raw > EW_WRITEUNINSTALLER + num_insert_max {
                continue;
            }
            let p = &cmd.params;
            if p[4] != 0 || p[5] != 0 || p[0] <= 1 || p[3] <= 1 {
                continue;
            }
            let alt = p[3];
            if !ctx.is_good_string(p[0]) || !ctx.is_good_string(alt) {
                continue;
            }
            let (idx, additional) = match ctx.get_var_index_finished(alt, kind65, '\\' as u32) {
                Some(v) => v,
                None => continue,
            };
            if idx != VAR_INSTDIR {
                continue;
            }
            if ctx.are_strings_equal(alt.wrapping_add(additional as u32), p[0]) {
                mask |= 1u32 << (raw - EW_WRITEUNINSTALLER);
            }
        }
        if mask == 1 {
            park_detected = true;
        } else if mask != 0 {
            let new_kind = match (ctx.is_unicode, mask) {
                (true, 8) => NsisKind::Park2,
                (true, 16) => NsisKind::Park3,
                (false, 2) => NsisKind::Park2,
                (false, 4) => NsisKind::Park3,
                _ => kind65,
            };
            if new_kind != kind65 {
                park_detected = true;
                kind65 = new_kind;
            }
        }
    }

    let mut bad_cmd = find_bad_cmd(cmds, kind65, log_enabled, ctx.is_unicode);
    if bad_cmd >= EW_REGISTERDLL as i32 {
        if strong_park && !park_detected && bad_cmd < EW_SECTIONSET as i32 {
            kind65 = NsisKind::Park3;
            log_enabled = true;
            bad_cmd = find_bad_cmd(cmds, kind65, log_enabled, ctx.is_unicode);
            if bad_cmd > 0 && bad_cmd < EW_SECTIONSET as i32 {
                kind65 = NsisKind::Park2;
                log_enabled = false;
                bad_cmd = find_bad_cmd(cmds, kind65, log_enabled, ctx.is_unicode);
                if bad_cmd > 0 && bad_cmd < EW_SECTIONSET as i32 {
                    kind65 = NsisKind::Park1;
                    bad_cmd = find_bad_cmd(cmds, kind65, log_enabled, ctx.is_unicode);
                }
            }
        }
        if bad_cmd >= EW_SECTIONSET as i32 {
            log_enabled = !log_enabled;
            bad_cmd = find_bad_cmd(cmds, kind65, log_enabled, ctx.is_unicode);
            if bad_cmd >= EW_SECTIONSET as i32 && log_enabled {
                log_enabled = false;
                bad_cmd = find_bad_cmd(cmds, kind65, log_enabled, ctx.is_unicode);
            }
        }
    }

    Detect {
        kind65,
        is200,
        is225,
        log_enabled,
        bad_cmd,
    }
}

// ---------------------------------------------------------------------------
// Header parsing (7-Zip Parse + ReadEntries, non-script parts)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct RawItem {
    name: String,
    prefix: Option<usize>,
    pos: u32,
    filetime: u64,
    attrib: Option<u32>,
    patch_size: u32,
    is_uninstaller: bool,
    is_empty: bool,
}

struct HeaderInfo {
    items: Vec<RawItem>,
    prefixes: Vec<String>,
    detect: Detect,
}

fn is_absolute_path(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 2 && b[0] == b'\\' && b[1] == b'\\')
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
}

const LONG_PATH_LIMIT: usize = 60 + 260 * 4;
const PATH_BREAK_LIMIT: usize = 1 << 12;

fn parse_header(header: &[u8]) -> Result<HeaderInfo> {
    if header.len() < 4 + 12 * 8 {
        // still may be a valid 32-bit header; checked below
    }
    let mut is64 = false;
    if header.len() >= 4 + 12 * 8 {
        is64 = true;
        for k in 0..8 {
            if u32_at(header, 4 + 12 * k + 4) != 0 {
                is64 = false;
            }
        }
    }
    let bho_size = if is64 { 12 } else { 8 };
    if header.len() < 4 + bho_size * 8 {
        return Err(Error::invalid_header("nsis: header too small"));
    }
    let blk = |idx: usize| -> (u32, u32) {
        let base = 4 + bho_size * idx;
        (u32_at(header, base), u32_at(header, base + bho_size - 4))
    };
    let (_pages_off, _pages_num) = blk(0);
    let (_sections_off, _sections_num) = blk(1);
    let (entries_off, entries_num) = blk(2);
    let (strings_off, _strings_num) = blk(3);
    let (lang_off, _lang_num) = blk(4);

    let size = header.len() as u64;
    if (strings_off as u64) > size || (lang_off as u64) > size || (entries_off as u64) > size {
        return Err(Error::invalid_header("nsis: block offset out of range"));
    }
    if lang_off < strings_off {
        return Err(Error::invalid_header("nsis: language block before strings"));
    }
    let string_table_size = (lang_off - strings_off) as usize;
    if string_table_size < 2 {
        return Err(Error::invalid_header("nsis: string table too small"));
    }
    let str_start = strings_off as usize;
    if header[str_start + string_table_size - 1] != 0 {
        return Err(Error::invalid_header("nsis: string table not terminated"));
    }
    let is_unicode = u16le(&header[str_start..str_start + 2]) == 0;
    let num_chars = if is_unicode {
        if string_table_size & 1 != 0 {
            return Err(Error::invalid_header("nsis: odd unicode string table"));
        }
        if header[str_start + string_table_size - 2] != 0 {
            return Err(Error::invalid_header(
                "nsis: unicode string table not terminated",
            ));
        }
        string_table_size / 2
    } else {
        string_table_size
    };
    if entries_num > (1 << 24) {
        return Err(Error::invalid_header("nsis: entry count too large"));
    }
    if (entries_num as u64) * (CMD_SIZE as u64) > size - (entries_off as u64) {
        return Err(Error::invalid_header("nsis: entries out of range"));
    }

    let ctx = StringCtx {
        header,
        strings_off: str_start,
        num_chars,
        is_unicode,
    };

    let mut cmds: Vec<Cmd> = Vec::with_capacity(entries_num as usize);
    for i in 0..entries_num as usize {
        let base = entries_off as usize + i * CMD_SIZE;
        let mut params = [0u32; 6];
        for j in 0..6 {
            params[j] = u32_at(header, base + 4 + 4 * j);
        }
        cmds.push(Cmd {
            raw: u32_at(header, base),
            params,
        });
    }

    let detect = detect_type(&ctx, &cmds);
    let kind65 = detect.kind65;
    let spec_var: u32 = if detect.is225 {
        VAR_SPEC_OUTDIR_225
    } else {
        VAR_SPEC_OUTDIR
    };

    let mut prefixes: Vec<String> = vec!["$INSTDIR".to_string()];
    let mut spec_outdir = String::new();
    let mut items: Vec<RawItem> = Vec::new();
    let mut createdir_stopped = false;
    let mut filename_stopped = false;

    // Closure-free helpers as macros would obscure borrow rules; inline
    // the SetItemName logic where needed via a small local function
    // expressed as a block through a helper struct would be overkill:
    // we implement it as a standalone fn below (`set_item_name`).
    for (kkk, cmd) in cmds.iter().enumerate() {
        let id = get_cmd(cmd.raw, kind65, detect.log_enabled, is_unicode);
        let p = &cmd.params;
        match id {
            x if x == EW_CREATEDIR => {
                let is_set_out_path = p[1] != 0;
                if is_set_out_path && !createdir_stopped {
                    let par0 = p[0];
                    let (idx, res_off) = ctx
                        .get_var_index_offset(par0, kind65)
                        .unwrap_or((u32::MAX, 0));
                    let suffix_pos = if idx == spec_var || idx == VAR_OUTDIR {
                        par0.wrapping_add(res_off as u32)
                    } else {
                        par0
                    };
                    let raw = ctx.read_string_raw(suffix_pos, kind65, detect.is200, detect.is225);
                    let mut expanded = if idx == spec_var {
                        format!("{}{}", spec_outdir, raw)
                    } else if idx == VAR_OUTDIR {
                        format!("{}{}", prefixes.last().cloned().unwrap_or_default(), raw)
                    } else {
                        raw
                    };
                    let n = expanded.chars().count();
                    if n >= PATH_BREAK_LIMIT {
                        createdir_stopped = true;
                    }
                    if n >= LONG_PATH_LIMIT {
                        expanded = "[LONG_PATH_DIR]".to_string();
                    }
                    prefixes.push(expanded);
                }
            }
            x if x == EW_ASSIGNVAR => {
                if p[0] == spec_var {
                    spec_outdir.clear();
                    if ctx.is_var_str(p[1], kind65, VAR_OUTDIR) && p[2] == 0 && p[3] == 0 {
                        spec_outdir = prefixes.last().cloned().unwrap_or_default();
                    }
                }
            }
            x if x == EW_EXTRACTFILE => {
                let mut item = RawItem {
                    name: String::new(),
                    prefix: None,
                    pos: p[2],
                    filetime: (p[3] as u64) | ((p[4] as u64) << 32),
                    attrib: None,
                    patch_size: 0,
                    is_uninstaller: false,
                    is_empty: false,
                };
                set_item_name(
                    &ctx,
                    &prefixes,
                    &mut item,
                    p[1],
                    kind65,
                    detect.is200,
                    detect.is225,
                    &mut filename_stopped,
                );
                // InstallLib macro hack (7-Zip): a File $R0 whose real
                // name was saved in $R4 ~28 commands earlier.
                if ctx.is_var_str(p[1], kind65, 10) {
                    let mut back = 28usize;
                    if kkk > 1 && cmds[kkk - 1].raw == EW_NOP {
                        back -= 2;
                    }
                    if kkk > back {
                        let prev = &cmds[kkk - back];
                        if prev.raw == EW_ASSIGNVAR
                            && prev.params[0] == 14
                            && prev.params[2] == 0
                            && prev.params[3] == 0
                        {
                            item.prefix = None;
                            item.name.clear();
                            set_item_name(
                                &ctx,
                                &prefixes,
                                &mut item,
                                prev.params[1],
                                kind65,
                                detect.is200,
                                detect.is225,
                                &mut filename_stopped,
                            );
                        }
                    }
                }
                items.push(item);
            }
            x if x == EW_SETFILEATTRIBUTES => {
                if kkk > 0 && cmds[kkk - 1].raw == EW_EXTRACTFILE && p[0] == cmds[kkk - 1].params[1]
                {
                    if let Some(last) = items.last_mut() {
                        last.attrib = Some(p[1]);
                    }
                }
            }
            x if x == EW_FOPEN => {
                let acc = p[1];
                let creat = p[2];
                if creat == 2 && acc == (1u32 << 30) && kkk + 1 < cmds.len() {
                    // Z7_NSIS_WIN_CREATE_ALWAYS / GENERIC_WRITE.
                    // (7-Zip compares the raw id here; the converted
                    // id is used so Park layouts, which shift ids
                    // >= REGISTERDLL, also match.)
                    let next = &cmds[kkk + 1];
                    if get_cmd(next.raw, kind65, detect.log_enabled, is_unicode) == EW_FCLOSE
                        && next.params[0] == p[0]
                    {
                        let mut item = RawItem {
                            name: String::new(),
                            prefix: None,
                            pos: 0,
                            filetime: 0,
                            attrib: None,
                            patch_size: 0,
                            is_uninstaller: false,
                            is_empty: true,
                        };
                        set_item_name(
                            &ctx,
                            &prefixes,
                            &mut item,
                            p[3],
                            kind65,
                            detect.is200,
                            detect.is225,
                            &mut filename_stopped,
                        );
                        items.push(item);
                    }
                }
            }
            x if x == EW_WRITEUNINSTALLER => {
                let path_ok = p[0] > 0 && ctx.is_good_string(p[0]);
                if !path_ok {
                    continue;
                }
                if detect.bad_cmd >= 0 && detect.bad_cmd <= EW_WRITEUNINSTALLER as i32 {
                    continue;
                }
                let mut item = RawItem {
                    name: String::new(),
                    prefix: None,
                    pos: p[1],
                    filetime: 0,
                    attrib: None,
                    patch_size: p[2],
                    is_uninstaller: true,
                    is_empty: false,
                };
                set_item_name(
                    &ctx,
                    &prefixes,
                    &mut item,
                    p[0],
                    kind65,
                    detect.is200,
                    detect.is225,
                    &mut filename_stopped,
                );
                let param3 = p[3];
                if param3 != 0 && item.prefix.is_some() {
                    set_item_name(
                        &ctx,
                        &prefixes,
                        &mut item,
                        param3,
                        kind65,
                        detect.is200,
                        detect.is225,
                        &mut filename_stopped,
                    );
                }
                item.prefix = None;
                items.push(item);
            }
            _ => {}
        }
    }

    Ok(HeaderInfo {
        items,
        prefixes,
        detect,
    })
}

#[allow(clippy::too_many_arguments)]
fn set_item_name(
    ctx: &StringCtx,
    prefixes: &[String],
    item: &mut RawItem,
    str_pos: u32,
    kind65: NsisKind,
    is200: bool,
    is225: bool,
    filename_stopped: &mut bool,
) {
    item.prefix = None;
    if *filename_stopped {
        item.name = "[UNKNOWN_PATH_FILE]".to_string();
        return;
    }
    let raw = ctx.read_string_raw(str_pos, kind65, is200, is225);
    let is_abs = ctx.is_absolute_path_var(str_pos, kind65);
    let n = raw.chars().count();
    if n >= LONG_PATH_LIMIT {
        item.name = "[LONG_PATH_FILE]".to_string();
    } else {
        item.name = raw.clone();
        if !is_abs && !is_absolute_path(&raw) {
            item.prefix = Some(prefixes.len().saturating_sub(1));
        }
    }
    if n >= PATH_BREAK_LIMIT {
        *filename_stopped = true;
    }
}

fn reduced_name(item: &RawItem, prefixes: &[String], stub_empty: bool) -> String {
    let mut s = String::new();
    if let Some(pi) = item.prefix {
        if let Some(prefix) = prefixes.get(pi) {
            s += prefix;
            if !s.is_empty() && !s.ends_with('\\') {
                s.push('\\');
            }
        }
    }
    if item.name.is_empty() {
        s += "file";
    } else {
        s += &item.name;
    }
    // Strip a leading "$INSTDIR\" (9 chars, case-insensitive), plus
    // one more '\' if present.
    let lower_head: String = s.chars().take(9).collect::<String>().to_ascii_lowercase();
    if lower_head == "$instdir\\" {
        s = s.chars().skip(9).collect();
        if s.starts_with('\\') {
            s.remove(0);
        }
    }
    if item.patch_size != 0 && stub_empty {
        s += ".nsis";
    }
    s.replace('\\', "/")
}

// ---------------------------------------------------------------------------
// DEFLATE (standard via own inflate, NSIS stored-block variant via own inflate)
// ---------------------------------------------------------------------------

fn inflate_standard(input: &[u8], expected: Option<usize>) -> Result<Vec<u8>> {
    // 자체 디플레이트 디코더로 표준 스트림을 푼다.
    let mut dec = crate::codec::deflate::DeflateDecoder::new(input);
    let mut out: Vec<u8> = Vec::with_capacity(expected.unwrap_or(0).min(1 << 20));
    let mut buf = [0u8; 65536];
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() > MAX_OUT {
                    return Err(Error::corrupted("nsis: deflate output too large"));
                }
                if let Some(exp) = expected {
                    if out.len() > exp {
                        return Err(Error::corrupted(
                            "nsis: deflate output longer than expected",
                        ));
                    }
                }
            }
            Err(e) => return Err(Error::codec("deflate", e.to_string())),
        }
    }
    if let Some(exp) = expected {
        if out.len() != exp {
            return Err(Error::codec(
                "deflate",
                format!("expected {} bytes, got {}", exp, out.len()),
            ));
        }
    }
    Ok(out)
}

// Own inflate, adapted from the crate's Deflate64 decoder logic, with
// the NSIS stored-block quirk selectable.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bitcnt: u32,
}
impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bitcnt: 0,
        }
    }
    fn need(&mut self, n: u32) -> Result<()> {
        while self.bitcnt < n {
            let b = *self
                .data
                .get(self.pos)
                .ok_or_else(|| Error::codec("deflate", "truncated"))?;
            self.pos += 1;
            self.bitbuf |= (b as u64) << self.bitcnt;
            self.bitcnt += 8;
        }
        Ok(())
    }
    fn bits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let v = (self.bitbuf & ((1u64 << n) - 1)) as u32;
        self.bitbuf >>= n;
        self.bitcnt -= n;
        Ok(v)
    }
    fn align(&mut self) {
        let drop = self.bitcnt % 8;
        self.bitbuf >>= drop;
        self.bitcnt -= drop;
    }
}

struct Huffman {
    counts: [u16; 17],
    symbols: Vec<u16>,
    max_len: u32,
}
impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 17];
        for &l in lengths {
            if l as u32 > 16 {
                return Err(Error::codec("deflate", "code length too large"));
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;
        let mut left: i32 = 1;
        let mut max_len = 0u32;
        for len in 1..=16usize {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(Error::codec("deflate", "over-subscribed code"));
            }
            if counts[len] > 0 {
                max_len = len as u32;
            }
        }
        let mut offs = [0u16; 18];
        for len in 1..=16usize {
            offs[len + 1] = offs[len] + counts[len];
        }
        let mut symbols = vec![0u16; offs[17] as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Self {
            counts,
            symbols,
            max_len,
        })
    }
    fn decode(&self, br: &mut BitReader) -> Result<u16> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=self.max_len {
            code = (code << 1) | br.bits(1)? as i32;
            let count = self.counts[len as usize] as i32;
            if code - first < count {
                let idx = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(idx)
                    .copied()
                    .ok_or_else(|| Error::codec("deflate", "bad code"));
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(Error::codec("deflate", "invalid huffman code"))
    }
}

const LEN_BASE: [u32; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u32; 32] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 32769, 49153,
];
const DIST_EXTRA: [u32; 32] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14,
];

fn inflate_own(input: &[u8], nsis_stored: bool, expected: Option<usize>) -> Result<Vec<u8>> {
    let limit = expected.unwrap_or(MAX_OUT);
    let mut out: Vec<u8> = Vec::with_capacity(expected.unwrap_or(0).min(1 << 20));
    let mut br = BitReader::new(input);
    loop {
        let last = br.bits(1)?;
        let btype = br.bits(2)?;
        match btype {
            0 => {
                br.align();
                let len = br.bits(16)? as usize;
                if !nsis_stored {
                    let nlen = br.bits(16)?;
                    if (len as u32) != (!nlen & 0xFFFF) {
                        return Err(Error::codec("deflate", "stored block length mismatch"));
                    }
                }
                if out.len() + len > limit {
                    return Err(Error::codec(
                        "deflate",
                        "stored block exceeds expected size",
                    ));
                }
                for _ in 0..len {
                    out.push(br.bits(8)? as u8);
                }
            }
            1 => {
                let mut lens = [0u8; 288];
                for (i, l) in lens.iter_mut().enumerate() {
                    *l = if i < 144 {
                        8
                    } else if i < 256 {
                        9
                    } else if i < 280 {
                        7
                    } else {
                        8
                    };
                }
                let lit = Huffman::new(&lens)?;
                let dist = Huffman::new(&[5u8; 32])?;
                inflate_block(&mut br, &lit, &dist, &mut out, limit)?;
            }
            2 => {
                let hlit = br.bits(5)? as usize + 257;
                let hdist = br.bits(5)? as usize + 1;
                let hclen = br.bits(4)? as usize + 4;
                if hlit > 288 || hdist > 32 {
                    return Err(Error::codec("deflate", "bad code counts"));
                }
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut cl_lens = [0u8; 19];
                for &idx in ORDER.iter().take(hclen) {
                    cl_lens[idx] = br.bits(3)? as u8;
                }
                let cl = Huffman::new(&cl_lens)?;
                let total = hlit + hdist;
                let mut lens: Vec<u8> = Vec::with_capacity(total);
                while lens.len() < total {
                    let sym = cl.decode(&mut br)?;
                    match sym {
                        0..=15 => lens.push(sym as u8),
                        16 => {
                            let prev = *lens
                                .last()
                                .ok_or_else(|| Error::codec("deflate", "repeat without history"))?;
                            let rep = br.bits(2)? as usize + 3;
                            lens.extend(std::iter::repeat_n(prev, rep));
                        }
                        17 => {
                            let rep = br.bits(3)? as usize + 3;
                            lens.extend(std::iter::repeat_n(0u8, rep));
                        }
                        18 => {
                            let rep = br.bits(7)? as usize + 11;
                            lens.extend(std::iter::repeat_n(0u8, rep));
                        }
                        _ => return Err(Error::codec("deflate", "bad code-length symbol")),
                    }
                    if lens.len() > total {
                        return Err(Error::codec("deflate", "too many lengths"));
                    }
                }
                let lit = Huffman::new(&lens[..hlit])?;
                let dist = Huffman::new(&lens[hlit..])?;
                inflate_block(&mut br, &lit, &dist, &mut out, limit)?;
            }
            _ => return Err(Error::codec("deflate", "reserved block type")),
        }
        if last == 1 {
            break;
        }
    }
    if let Some(exp) = expected {
        if out.len() != exp {
            return Err(Error::codec(
                "deflate",
                format!("expected {} bytes, got {}", exp, out.len()),
            ));
        }
    }
    Ok(out)
}

fn inflate_block(
    br: &mut BitReader,
    lit: &Huffman,
    dist: &Huffman,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<()> {
    loop {
        let sym = lit.decode(br)? as u32;
        if sym < 256 {
            if out.len() >= limit {
                return Err(Error::codec("deflate", "output exceeds expected size"));
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let idx = (sym - 257) as usize;
            if idx >= LEN_BASE.len() {
                return Err(Error::codec("deflate", "bad length symbol"));
            }
            let len = LEN_BASE[idx] + br.bits(LEN_EXTRA[idx])?;
            let dsym = dist.decode(br)? as usize;
            if dsym >= DIST_BASE.len() {
                return Err(Error::codec("deflate", "bad distance symbol"));
            }
            let d = DIST_BASE[dsym] as usize + br.bits(DIST_EXTRA[dsym])? as usize;
            if d > out.len() || d == 0 {
                return Err(Error::codec("deflate", "distance too far back"));
            }
            if out.len() + len as usize > limit {
                return Err(Error::codec("deflate", "output exceeds expected size"));
            }
            let start = out.len() - d;
            for i in 0..len as usize {
                let b = out[start + i];
                out.push(b);
            }
        }
    }
}

fn inflate_nsis_mode(input: &[u8], nsis_stored: bool, expected: Option<usize>) -> Result<Vec<u8>> {
    if nsis_stored {
        inflate_own(input, true, expected)
    } else {
        // Standard DEFLATE: own standard inflate first, NSIS-variant inflate as fallback.
        match inflate_standard(input, expected) {
            Ok(v) => Ok(v),
            Err(e1) => match inflate_own(input, false, expected) {
                Ok(v) => Ok(v),
                Err(_) => Err(e1),
            },
        }
    }
}

// ---------------------------------------------------------------------------
// LZMA (raw, optional filter flag byte)
// ---------------------------------------------------------------------------

// x86 BCJ 변환 결과입니다.
enum BcjOutcome {
    Converted,
    ContinueCont,
}

// BCJ 후보 바이트인지 확인합니다.
fn bcj_is_byte(b: u8) -> bool {
    (b & 0xFE) == 0xE8
}

// 주소 최상위 바이트가 변환이 필요한 값인지 확인합니다.
fn bcj_need_conv(b: u32) -> bool {
    ((b + 1) & 0xFE) == 0
}

// 후보 위치에서 단순 변환을 적용합니다.
fn bcj_convert_simple(data: &mut [u8], p: usize, encoding: bool) -> BcjOutcome {
    if p + 4 > data.len() {
        return BcjOutcome::ContinueCont;
    }
    let mut v = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
    v = v.wrapping_add(1 << 24);
    if v & 0xFE00_0000 != 0 {
        return BcjOutcome::ContinueCont;
    }
    let c = (p + 4) as u32;
    if encoding {
        v = v.wrapping_add(c);
    } else {
        v = v.wrapping_sub(c);
    }
    v &= (1 << 25) - 1;
    v = v.wrapping_sub(1 << 24);
    data[p..p + 4].copy_from_slice(&v.to_le_bytes());
    BcjOutcome::Converted
}

// 첫 그룹에서 찾은 후보에 마스크를 반영한 변환을 적용합니다.
fn bcj_convert_masked(data: &mut [u8], p: usize, mask: &mut u32, encoding: bool) -> BcjOutcome {
    if p + 4 > data.len() {
        return BcjOutcome::ContinueCont;
    }
    let mut v = u32::from_le_bytes(data[p..p + 4].try_into().unwrap());
    v = v.wrapping_add(1 << 24);
    if v & 0xFE00_0000 != 0 {
        return BcjOutcome::ContinueCont;
    }
    let c = (p + 4) as u32;
    if encoding {
        v = v.wrapping_add(c);
    } else {
        v = v.wrapping_sub(c);
    }
    *mask <<= 3;
    if bcj_need_conv(v >> *mask) {
        v ^= (0x100u32 << *mask).wrapping_sub(1);
        let c = (p + 4) as u32;
        if encoding {
            v = v.wrapping_add(c);
        } else {
            v = v.wrapping_sub(c);
        }
    }
    *mask = 0;
    v &= (1 << 25) - 1;
    v = v.wrapping_sub(1 << 24);
    data[p..p + 4].copy_from_slice(&v.to_le_bytes());
    BcjOutcome::Converted
}

// LZMA SDK의 x86 BCJ 변환을 양방향으로 적용합니다.
fn bcj_x86_convert(data: &mut [u8], encoding: bool) {
    if data.len() < 5 {
        return;
    }
    let lim = data.len() - 4;
    let mut mask: u32 = 0;
    let mut p: usize = 0;
    let mut first = true;
    let mut in_main = false;
    'outer: loop {
        if in_main {
            // 메인 스캔에서는 후보가 나올 때마다 단순 변환만 적용합니다.
            if p >= lim {
                return;
            }
            let group = p;
            p += 4;
            let candidate = if bcj_is_byte(data[group]) {
                group + 1
            } else if bcj_is_byte(data[group + 1]) {
                group + 2
            } else if bcj_is_byte(data[group + 2]) {
                group + 3
            } else if bcj_is_byte(data[group + 3]) {
                group + 4
            } else {
                continue 'outer;
            };
            p = candidate;
            if p > lim {
                return;
            }
            match bcj_convert_simple(data, p, encoding) {
                BcjOutcome::Converted => {
                    p += 4;
                }
                BcjOutcome::ContinueCont => {
                    in_main = false;
                }
            }
            continue 'outer;
        }

        if !first {
            mask |= 4;
        }
        first = false;
        if p >= lim {
            return;
        }
        let group = p;
        p += 4;
        let mut candidate: Option<usize> = None;
        if bcj_is_byte(data[group]) {
            candidate = Some(group + 1);
        } else {
            mask >>= 1;
            if bcj_is_byte(data[group + 1]) {
                candidate = Some(group + 2);
            } else {
                mask >>= 1;
                if bcj_is_byte(data[group + 2]) {
                    candidate = Some(group + 3);
                } else {
                    mask = 0;
                    if bcj_is_byte(data[group + 3]) {
                        p = group + 4;
                        match bcj_convert_simple(data, p, encoding) {
                            BcjOutcome::Converted => {
                                p += 4;
                                in_main = true;
                                continue 'outer;
                            }
                            BcjOutcome::ContinueCont => continue 'outer,
                        }
                    }
                }
            }
        }
        if let Some(cp) = candidate {
            p = cp;
            if mask == 0 {
                match bcj_convert_simple(data, p, encoding) {
                    BcjOutcome::Converted => {
                        p += 4;
                        in_main = true;
                        continue 'outer;
                    }
                    BcjOutcome::ContinueCont => continue 'outer,
                }
            }
            if p > lim {
                return;
            }
            if mask > 4 || mask == 3 {
                mask >>= 1;
                continue 'outer;
            }
            mask >>= 1;
            if bcj_need_conv(data[p + mask as usize] as u32) {
                continue 'outer;
            }
            match bcj_convert_masked(data, p, &mut mask, encoding) {
                BcjOutcome::Converted => {
                    p += 4;
                    in_main = true;
                }
                BcjOutcome::ContinueCont => {}
            }
            continue 'outer;
        }
        in_main = true;
    }
}

fn decode_lzma_packed(packed: &[u8], filter_flag: bool, expected: Option<u32>) -> Result<Vec<u8>> {
    #[cfg(not(feature = "lzma"))]
    {
        let _ = (packed, filter_flag, expected);
        return Err(Error::unsupported_format("nsis: lzma support disabled"));
    }
    #[cfg(feature = "lzma")]
    {
        let mut off = 0usize;
        let mut use_bcj = false;
        if filter_flag {
            if packed.is_empty() {
                return Err(Error::corrupted("nsis: empty lzma block"));
            }
            let f = packed[0];
            if f > 1 {
                return Err(Error::corrupted("nsis: bad lzma filter flag"));
            }
            use_bcj = f == 1;
            off = 1;
        }
        if packed.len() < off + 5 {
            return Err(Error::corrupted("nsis: short lzma properties"));
        }
        let params = LzmaParams::from_props(&packed[off..off + 5])?;
        let exp = expected.map(|v| v as u64);
        let mut out = decode_raw(&packed[off + 5..], &params, exp)?;
        if use_bcj {
            // LZMA를 푼 뒤에 BCJ 변환을 되돌립니다.
            bcj_x86_convert(&mut out, false);
        }
        if let Some(e) = expected {
            if out.len() as u64 != e as u64 {
                return Err(Error::codec(
                    "lzma",
                    format!("expected {} bytes, got {}", e, out.len()),
                ));
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// NSIS-variant bzip2
// ---------------------------------------------------------------------------

fn bz_crc(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, entry) in table.iter_mut().enumerate() {
        let mut c = (i as u32) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04C1_1DB7
            } else {
                c << 1
            };
        }
        *entry = c;
    }
    let mut v: u32 = 0xFFFF_FFFF;
    for &b in data {
        v = table[(((v >> 24) as u8) ^ b) as usize] ^ (v << 8);
    }
    v ^ 0xFFFF_FFFF
}

// NSIS bzip2 blocks are bit-packed: the 0x31/0x17 marker bits follow
// the previous block's end-of-block bits immediately (only the very
// first marker is byte-aligned).  These helpers copy bit ranges.
fn get_bits_msb(data: &[u8], bitpos: usize, n: usize) -> u32 {
    let mut v: u32 = 0;
    for i in 0..n {
        let bp = bitpos + i;
        let byte = data.get(bp / 8).copied().unwrap_or(0);
        let bit = (byte >> (7 - (bp % 8))) & 1;
        v = (v << 1) | bit as u32;
    }
    v
}

fn acc_push(out: &mut Vec<u8>, acc: &mut u64, acc_bits: &mut u32, val: u32, n: u32) {
    if n == 0 {
        return;
    }
    *acc = (*acc << n) | (val as u64 & ((1u64 << n) - 1));
    *acc_bits += n;
    while *acc_bits >= 8 {
        let shift = *acc_bits - 8;
        out.push(((*acc >> shift) & 0xFF) as u8);
        *acc_bits -= 8;
        if *acc_bits == 0 {
            *acc = 0;
        } else {
            *acc &= (1u64 << *acc_bits) - 1;
        }
    }
}

// Pack `bit_len` bits starting at `start_bit` (MSB first), optionally
// preceded by a single zero bit (the standard-bzip2 randomised flag
// that NSIS omits), into bytes, zero-padding the final byte.
fn bits_to_bytes_from(data: &[u8], start_bit: usize, bit_len: usize, insert_rand: bool) -> Vec<u8> {
    let total_bits = bit_len + insert_rand as usize;
    let mut out: Vec<u8> = Vec::with_capacity(total_bits.div_ceil(8));
    let (mut acc, mut acc_bits): (u64, u32) = (0, 0);
    if insert_rand {
        acc_push(&mut out, &mut acc, &mut acc_bits, 0, 1);
    }
    let mut remaining = bit_len;
    let mut bitpos = start_bit;
    while remaining > 0 {
        let byte = data.get(bitpos / 8).copied().unwrap_or(0);
        let off = bitpos % 8;
        let avail = 8 - off;
        let take = avail.min(remaining) as u32;
        let val = ((byte >> (8 - off - take as usize)) & (((1u32 << take) - 1) as u8)) as u32;
        acc_push(&mut out, &mut acc, &mut acc_bits, val, take);
        bitpos += take as usize;
        remaining -= take as usize;
    }
    if acc_bits > 0 {
        out.push(((acc << (8 - acc_bits)) & 0xFF) as u8);
    }
    out
}

const BZ_BLOCK_MAGIC: [u8; 6] = [0x31, 0x41, 0x59, 0x26, 0x53, 0x59];
const BZ_EOS_MAGIC: [u8; 6] = [0x17, 0x72, 0x45, 0x38, 0x50, 0x90];

// Decode a standard bzip2 stream tolerantly: stop at the first error
// (the dummy block CRC) keeping whatever output was produced.
fn bz_decode_tolerant(transformed: &[u8]) -> (Vec<u8>, usize) {
    // 자체 BZip2 디코더를 블록 검증 생략 모드로 쓴다.
    // 읽은 바이트 수는 비트 리더가 실제로 가져간 바이트 수이다.
    let mut dec = crate::codec::bzip2::BzDecoder::new_tolerant(transformed);
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        match dec.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if out.len() > 900_000 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    (out, dec.total_in())
}

fn bz_decode_clean(stream: &[u8]) -> Option<Vec<u8>> {
    // 자체 BZip2 디코더로 깨끗한 스트림을 푼다.
    let mut dec = crate::codec::bzip2::BzDecoder::new(stream);
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        match dec.read(&mut chunk) {
            Ok(0) => return Some(out),
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                if out.len() > MAX_OUT {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

// Build a clean single-block standard bzip2 stream at bit level:
// "BZh9" + block magic + CRC + [rand bit] + `seg_bits` payload bits
// copied from `input` at `payload_start`, then the EOS magic and
// combined CRC (= block CRC for one block) immediately following
// the payload bits (bzip2 streams are bit-packed; there is no byte
// alignment padding between a block and the EOS magic).
fn bz_build_clean(
    input: &[u8],
    payload_start: usize,
    seg_bits: usize,
    insert_rand: bool,
    crc: u32,
) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let (mut acc, mut acc_bits): (u64, u32) = (0, 0);
    for &b in b"BZh9" {
        acc_push(&mut out, &mut acc, &mut acc_bits, b as u32, 8);
    }
    for &b in &BZ_BLOCK_MAGIC {
        acc_push(&mut out, &mut acc, &mut acc_bits, b as u32, 8);
    }
    for &b in &crc.to_be_bytes() {
        acc_push(&mut out, &mut acc, &mut acc_bits, b as u32, 8);
    }
    if insert_rand {
        acc_push(&mut out, &mut acc, &mut acc_bits, 0, 1);
    }
    let mut remaining = seg_bits;
    let mut bitpos = payload_start;
    while remaining > 0 {
        let byte = input.get(bitpos / 8).copied().unwrap_or(0);
        let off = bitpos % 8;
        let take = (8 - off).min(remaining) as u32;
        let val = ((byte >> (8 - off - take as usize)) & (((1u32 << take) - 1) as u8)) as u32;
        acc_push(&mut out, &mut acc, &mut acc_bits, val, take);
        bitpos += take as usize;
        remaining -= take as usize;
    }
    for &b in &BZ_EOS_MAGIC {
        acc_push(&mut out, &mut acc, &mut acc_bits, b as u32, 8);
    }
    for &b in &crc.to_be_bytes() {
        acc_push(&mut out, &mut acc, &mut acc_bits, b as u32, 8);
    }
    if acc_bits > 0 {
        out.push(((acc << (8 - acc_bits)) & 0xFF) as u8);
    }
    out
}

// Decode one NSIS bzip2 block whose 0x31 marker starts at bit
// `marker_bit`.  Returns the block output and the bit position of
// the next marker.  The block end (next marker) is found by trying
// candidate marker bit positions near where the tolerant decode
// stopped and validating each by rebuilding a clean standard
// stream (correct CRCs) that must reproduce the tolerant output.
fn decode_nsis_bzip2_block(input: &[u8], marker_bit: usize) -> Result<(Vec<u8>, usize)> {
    let payload_start = marker_bit + 8;
    let total_bits = input.len() * 8;
    if payload_start > total_bits {
        return Err(Error::codec("bzip2", "nsis bzip2: truncated block"));
    }
    for &insert_rand in &[true, false] {
        let cap_bits = (total_bits - payload_start).min(1_200_000 * 8);
        let mut transformed: Vec<u8> = Vec::with_capacity(14 + cap_bits / 8 + 1);
        transformed.extend_from_slice(b"BZh9");
        transformed.extend_from_slice(&BZ_BLOCK_MAGIC);
        transformed.extend_from_slice(&[0, 0, 0, 0]);
        transformed.extend_from_slice(&bits_to_bytes_from(
            input,
            payload_start,
            cap_bits,
            insert_rand,
        ));
        let (block_out, total_in) = bz_decode_tolerant(&transformed);
        if block_out.is_empty() || block_out.len() > 900_000 {
            continue;
        }
        let crc = bz_crc(&block_out);
        let expected_lt = total_in.saturating_sub(14) as isize;
        if expected_lt <= 0 {
            continue;
        }
        // Transformed payload bytes the decoder loaded include up to
        // a few bytes of lookahead past the end-of-block symbol, so
        // the true payload length in bytes is expected_lt-6..=expected_lt.
        // Convert that range to a marker bit-position window.
        let lt_lo = (expected_lt - 6).max(1);
        let lt_hi = expected_lt;
        let seg_lo = ((lt_lo - 1) * 8) as usize;
        let seg_hi = (lt_hi * 8 - 1) as usize;
        let mut candidates: Vec<usize> = Vec::new();
        let mut mp = payload_start + seg_lo;
        let mp_hi = payload_start + seg_hi;
        while mp <= mp_hi && mp + 8 <= total_bits {
            let v = get_bits_msb(input, mp, 8);
            if v == 0x31 || v == 0x17 {
                candidates.push(mp);
            }
            mp += 1;
        }
        candidates.sort_unstable_by(|a, b| b.cmp(a));
        for &cand in &candidates {
            let seg_bits = cand - payload_start;
            // Try no trailing padding first (bit-packed blocks), then
            // 1..7 padding bits before the marker (byte-aligned
            // variant encoders): effective payload = seg_bits - pad.
            for pad in 0..8usize {
                if pad > seg_bits {
                    break;
                }
                let clean = bz_build_clean(input, payload_start, seg_bits - pad, insert_rand, crc);
                if let Some(clean_out) = bz_decode_clean(&clean) {
                    if clean_out == block_out {
                        return Ok((block_out, cand));
                    }
                }
            }
        }
    }
    Err(Error::codec(
        "bzip2",
        "nsis bzip2: block resynchronisation failed",
    ))
}

fn decode_nsis_bzip2(input: &[u8], expected: Option<usize>) -> Result<Vec<u8>> {
    if input.is_empty() {
        return Err(Error::codec("bzip2", "nsis bzip2: empty stream"));
    }
    let mut out: Vec<u8> = Vec::new();
    let mut pos_bit = 0usize;
    loop {
        if pos_bit + 8 > input.len() * 8 {
            break;
        }
        let marker = get_bits_msb(input, pos_bit, 8);
        if marker == 0x17 {
            break;
        }
        if marker != 0x31 {
            return Err(Error::codec(
                "bzip2",
                format!(
                    "nsis bzip2: bad block marker {:#x} at bit {}",
                    marker, pos_bit
                ),
            ));
        }
        let (block_out, next) = decode_nsis_bzip2_block(input, pos_bit)?;
        out.extend_from_slice(&block_out);
        if out.len() > MAX_OUT {
            return Err(Error::corrupted("nsis: bzip2 output too large"));
        }
        if let Some(exp) = expected {
            if out.len() > exp {
                return Err(Error::codec(
                    "bzip2",
                    "nsis bzip2: output longer than expected",
                ));
            }
        }
        if next <= pos_bit {
            return Err(Error::codec("bzip2", "nsis bzip2: block made no progress"));
        }
        pos_bit = next;
    }
    if let Some(exp) = expected {
        if out.len() != exp {
            return Err(Error::codec(
                "bzip2",
                format!("expected {} bytes, got {}", exp, out.len()),
            ));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Per-block decoding
// ---------------------------------------------------------------------------

fn decode_packed(
    packed: &[u8],
    method: Method,
    filter_flag: bool,
    expected: Option<u32>,
    nsis_deflate: bool,
) -> Result<Vec<u8>> {
    match method {
        Method::Copy => Err(Error::unsupported_format(
            "nsis: compressed block in stored-header archive",
        )),
        Method::Deflate => {
            let exp = expected.map(|v| v as usize);
            let first = inflate_nsis_mode(packed, nsis_deflate, exp);
            match first {
                Ok(v) => Ok(v),
                Err(e1) => match inflate_nsis_mode(packed, !nsis_deflate, exp) {
                    Ok(v) => Ok(v),
                    Err(_) => Err(e1),
                },
            }
        }
        Method::Lzma => decode_lzma_packed(packed, filter_flag, expected),
        Method::Bzip2 => decode_nsis_bzip2(packed, expected.map(|v| v as usize)),
    }
}

fn is_lzma_direct(b: &[u8]) -> bool {
    if b.len() < 7 {
        return false;
    }
    b[0] == 0x5D && b[1] == 0 && b[2] == 0 && b[5] == 0 && (b[6] & 0x80) == 0
}

fn is_lzma_at(b: &[u8], filter_flag: &mut bool) -> bool {
    if is_lzma_direct(b) {
        *filter_flag = false;
        return true;
    }
    if !b.is_empty() && b[0] <= 1 && is_lzma_direct(&b[1..]) {
        *filter_flag = true;
        return true;
    }
    false
}

fn is_bzip2_at(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 0x31 && b[1] < 14
}

fn is_arc_pe(buf: &[u8], pos: usize) -> bool {
    if pos + 0x40 > buf.len() || &buf[pos..pos + 2] != b"MZ" {
        return false;
    }
    let pe = u32le(&buf[pos + 0x3C..pos + 0x40]) as usize;
    if !(0x40..=0x1000).contains(&pe) || pe & 7 != 0 {
        return false;
    }
    if pos + pe + 24 > buf.len() || &buf[pos + pe..pos + pe + 4] != b"PE\0\0" {
        return false;
    }
    u16le(&buf[pos + pe + 4 + 16..pos + pe + 4 + 18]) >= 96
}

fn apply_uninstaller_patch(patch: &[u8], stub: &[u8]) -> Result<Vec<u8>> {
    let mut dest = stub.to_vec();
    let mut p = 0usize;
    loop {
        if patch.len() - p < 4 {
            return Err(Error::corrupted("nsis: truncated uninstaller patch"));
        }
        let len = u32_at(patch, p) as usize;
        if len == 0 {
            if patch.len() - p != 4 {
                return Err(Error::corrupted(
                    "nsis: trailing bytes in uninstaller patch",
                ));
            }
            break;
        }
        if patch.len() - p < 8 {
            return Err(Error::corrupted("nsis: truncated uninstaller patch"));
        }
        let offs = u32_at(patch, p + 4) as usize;
        p += 8;
        if patch.len() - p < len || offs > dest.len() || len > dest.len() - offs {
            return Err(Error::corrupted("nsis: uninstaller patch out of range"));
        }
        dest[offs..offs + len].copy_from_slice(&patch[p..p + len]);
        p += len;
    }
    Ok(dest)
}

// ---------------------------------------------------------------------------
// Archive parsing
// ---------------------------------------------------------------------------

struct Extracted {
    data: Result<Vec<u8>>,
    size: u64,
    compressed_size: u64,
}

fn fallback_size_solid(stream: &[u8], base: usize, item: &RawItem) -> u64 {
    if item.is_empty {
        return 0;
    }
    let off = base + item.pos as usize;
    if off + 4 <= stream.len() {
        u32_at(stream, off) as u64
    } else {
        0
    }
}

fn extract_solid(stream: &[u8], header_size: usize, item: &RawItem, stub: &[u8]) -> Extracted {
    let base = 4 + header_size;
    if item.is_empty {
        return Extracted {
            data: Ok(Vec::new()),
            size: 0,
            compressed_size: 0,
        };
    }
    let fb = fallback_size_solid(stream, base, item);
    let do_extract = |stream: &[u8]| -> Result<(Vec<u8>, u64)> {
        let off = base
            .checked_add(item.pos as usize)
            .ok_or_else(|| Error::corrupted("nsis: solid item offset overflow"))?;
        if item.patch_size != 0 && item.is_uninstaller {
            if off + 4 > stream.len() {
                return Err(Error::corrupted("nsis: solid item out of range"));
            }
            let psz = u32_at(stream, off) as usize;
            if psz != item.patch_size as usize {
                return Err(Error::corrupted("nsis: uninstaller patch size mismatch"));
            }
            if off + 4 + psz > stream.len() {
                return Err(Error::corrupted("nsis: solid item out of range"));
            }
            let patch = &stream[off + 4..off + 4 + psz];
            let mut out = if stub.is_empty() {
                Vec::new()
            } else {
                apply_uninstaller_patch(patch, stub)?
            };
            let off2 = off + 4 + psz;
            if off2 + 4 > stream.len() {
                return Err(Error::corrupted("nsis: missing second uninstaller block"));
            }
            let sz2 = u32_at(stream, off2) as usize;
            if off2 + 4 + sz2 > stream.len() {
                return Err(Error::corrupted("nsis: solid item out of range"));
            }
            out.extend_from_slice(&stream[off2 + 4..off2 + 4 + sz2]);
            let packed = (psz + sz2) as u64;
            return Ok((out, packed));
        }
        if off + 4 > stream.len() {
            return Err(Error::corrupted("nsis: solid item out of range"));
        }
        let sz = u32_at(stream, off) as usize;
        if off + 4 + sz > stream.len() {
            return Err(Error::corrupted("nsis: solid item out of range"));
        }
        Ok((stream[off + 4..off + 4 + sz].to_vec(), sz as u64))
    };
    match do_extract(stream) {
        Ok((data, packed)) => {
            let size = data.len() as u64;
            Extracted {
                data: Ok(data),
                size,
                compressed_size: packed,
            }
        }
        Err(e) => Extracted {
            data: Err(e),
            size: fb,
            compressed_size: fb,
        },
    }
}

struct NonSolidCtx<'a> {
    arc: &'a [u8],
    data_base: usize,
    method: Method,
    filter_flag: bool,
    nsis_deflate: bool,
}

impl<'a> NonSolidCtx<'a> {
    // Decode the item at `off` (its length field).  Returns the data
    // and the total bytes consumed including the length field.
    fn decode_at(&self, off: usize, expected: Option<u32>) -> Result<(Vec<u8>, usize, u64)> {
        if off + 4 > self.arc.len() {
            return Err(Error::corrupted("nsis: data block out of range"));
        }
        let field = u32_at(self.arc, off);
        if field & MASK_COMPRESSED == 0 {
            let sz = field as usize;
            if let Some(exp) = expected {
                if sz as u32 != exp {
                    return Err(Error::corrupted("nsis: stored block size mismatch"));
                }
            }
            if off + 4 + sz > self.arc.len() {
                return Err(Error::corrupted("nsis: data block out of range"));
            }
            return Ok((self.arc[off + 4..off + 4 + sz].to_vec(), 4 + sz, sz as u64));
        }
        let packed_len = (field & !MASK_COMPRESSED) as usize;
        if off + 4 + packed_len > self.arc.len() {
            return Err(Error::corrupted("nsis: data block out of range"));
        }
        let packed = &self.arc[off + 4..off + 4 + packed_len];
        let data = decode_packed(
            packed,
            self.method,
            self.filter_flag,
            expected,
            self.nsis_deflate,
        )?;
        Ok((data, 4 + packed_len, packed_len as u64))
    }

    fn extract(&self, item: &RawItem, stub: &[u8]) -> Extracted {
        if item.is_empty {
            return Extracted {
                data: Ok(Vec::new()),
                size: 0,
                compressed_size: 0,
            };
        }
        let off = self.data_base + item.pos as usize;
        // Best-effort fallback size for error entries.
        let mut fb_size: u64 = 0;
        let mut fb_packed: u64 = 0;
        if off + 4 <= self.arc.len() {
            let f = u32_at(self.arc, off);
            if f & MASK_COMPRESSED == 0 {
                fb_size = f as u64;
                fb_packed = f as u64;
            } else {
                fb_packed = (f & !MASK_COMPRESSED) as u64;
            }
        }
        let result = (|| -> Result<(Vec<u8>, u64)> {
            if item.patch_size != 0 && item.is_uninstaller {
                let (patch, consumed1, packed1) = self.decode_at(off, Some(item.patch_size))?;
                let mut out = if stub.is_empty() {
                    Vec::new()
                } else {
                    apply_uninstaller_patch(&patch, stub)?
                };
                let (data2, _consumed2, packed2) = self.decode_at(off + consumed1, None)?;
                out.extend_from_slice(&data2);
                return Ok((out, packed1 + packed2));
            }
            let (data, _consumed, packed) = self.decode_at(off, None)?;
            Ok((data, packed))
        })();
        match result {
            Ok((data, packed)) => {
                let size = data.len() as u64;
                Extracted {
                    data: Ok(data),
                    size,
                    compressed_size: packed,
                }
            }
            Err(e) => Extracted {
                data: Err(e),
                size: fb_size,
                compressed_size: fb_packed,
            },
        }
    }
}

impl<R: Read + Seek> NsisReader<R> {
    pub fn new(mut inner: R) -> Result<Self> {
        inner.stream_position()?;
        let mut buf = Vec::new();
        inner.read_to_end(&mut buf)?;
        let (entries, meta) = parse_archive(&buf)?;
        Ok(Self {
            _phantom: std::marker::PhantomData,
            meta,
            entries,
            current: None,
            cursor: 0,
            finished: false,
        })
    }
}

fn parse_archive(buf: &[u8]) -> Result<(Vec<ParsedEntry>, ArchiveMetadata)> {
    // Locate the firstheader: signature is searched at 512-byte steps
    // from the start of the supplied stream (7-Zip behaviour).
    let mut found: Option<(usize, u32, u32, u32)> = None;
    let mut off = 0usize;
    while off + 28 <= buf.len() {
        if buf[off + 4..off + 20] == SIGNATURE {
            let flags = u32_at(buf, off);
            let header_size = u32_at(buf, off + 20);
            let arc_size = u32_at(buf, off + 24);
            if flags & !0xF == 0 && header_size > 0 && arc_size > 28 {
                found = Some((off, flags, header_size, arc_size));
                break;
            }
        }
        off += 512;
    }
    let (arc_pos, _flags, header_size_u32, arc_size_u32) =
        found.ok_or_else(|| Error::invalid_header("nsis: firstheader signature not found"))?;
    let header_size = header_size_u32 as usize;
    if header_size > MAX_HEADER {
        return Err(Error::invalid_header("nsis: header size too large"));
    }
    let arc_size = arc_size_u32 as usize;
    if arc_size > buf.len().saturating_sub(arc_pos) {
        return Err(Error::corrupted("nsis: truncated archive"));
    }
    if arc_size < 28 + 12 {
        return Err(Error::invalid_header("nsis: archive too small"));
    }
    let arc = &buf[arc_pos..arc_pos + arc_size];

    // PE stub before the archive (for patched uninstallers), nearest
    // preceding 512-aligned PE start, at most 1 MiB back.
    let mut stub: Vec<u8> = Vec::new();
    if arc_pos >= 512 {
        let mut p = arc_pos;
        while p >= 512 {
            p -= 512;
            if is_arc_pe(buf, p) {
                if arc_pos - p < (1 << 20) {
                    stub = buf[p..arc_pos].to_vec();
                }
                break;
            }
            if arc_pos - p >= (1 << 20) {
                break;
            }
        }
    }

    let data = &arc[28..];
    let first_u32 = u32_at(data, 0);
    let mut filter_flag = false;
    let (method, solid, header_compressed, header_packed_len): (Method, bool, bool, usize);
    if first_u32 == header_size_u32 {
        method = Method::Copy;
        solid = false;
        header_compressed = false;
        header_packed_len = header_size;
    } else if is_lzma_at(data, &mut filter_flag) {
        method = Method::Lzma;
        solid = true;
        header_compressed = true;
        header_packed_len = 0;
    } else if data[3] == 0x80 {
        solid = false;
        header_compressed = true;
        header_packed_len = (first_u32 & !MASK_COMPRESSED) as usize;
        if is_lzma_at(&data[4..], &mut filter_flag) {
            method = Method::Lzma;
        } else if is_bzip2_at(&data[4..]) {
            method = Method::Bzip2;
        } else {
            method = Method::Deflate;
        }
    } else if is_bzip2_at(data) {
        method = Method::Bzip2;
        solid = true;
        header_compressed = true;
        header_packed_len = 0;
    } else {
        method = Method::Deflate;
        solid = true;
        header_compressed = true;
        header_packed_len = 0;
    }

    // ---- obtain header bytes + a data source ----
    enum Source {
        Solid(Vec<u8>),
        NonSolid { data_base: usize },
    }
    let source: Source;
    let header_info: HeaderInfo;

    if solid {
        // Decode the whole solid stream; for DEFLATE try both stored
        // variants and validate against the in-stream header size.
        let mut last_err: Option<Error> = None;
        let mut chosen: Option<(Vec<u8>, HeaderInfo)> = None;
        let try_stream = |stream: &[u8]| -> std::result::Result<HeaderInfo, Error> {
            if stream.len() < 4 + header_size {
                return Err(Error::corrupted("nsis: solid stream shorter than header"));
            }
            if u32_at(stream, 0) as usize != header_size {
                return Err(Error::corrupted("nsis: solid header size mismatch"));
            }
            parse_header(&stream[4..4 + header_size])
        };
        match method {
            Method::Deflate => {
                // Decode once per mode, keep the stream that parses.
                for &nsis_stored in &[true, false] {
                    match inflate_nsis_mode(data, nsis_stored, None) {
                        Ok(stream) => {
                            if stream.len() >= 4 + header_size
                                && u32_at(&stream, 0) as usize == header_size
                            {
                                match parse_header(&stream[4..4 + header_size]) {
                                    Ok(info) => {
                                        chosen = Some((stream, info));
                                        break;
                                    }
                                    Err(e) => last_err = Some(e),
                                }
                            } else {
                                last_err =
                                    Some(Error::corrupted("nsis: solid header size mismatch"));
                            }
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
            }
            Method::Lzma => {
                let stream = decode_lzma_packed(data, filter_flag, None)?;
                {
                    let info = try_stream(&stream)?;
                    chosen = Some((stream, info))
                }
            }
            Method::Bzip2 => {
                let stream = decode_nsis_bzip2(data, None)?;
                {
                    let info = try_stream(&stream)?;
                    chosen = Some((stream, info))
                }
            }
            Method::Copy => return Err(Error::unsupported_format("nsis: solid stored archive")),
        }
        let (stream, info) = chosen.ok_or_else(|| {
            last_err.unwrap_or_else(|| Error::corrupted("nsis: solid header decode failed"))
        })?;
        header_info = info;
        source = Source::Solid(stream);
    } else if !header_compressed {
        // Stored header (Copy).
        if 32 + header_size > arc.len() {
            return Err(Error::corrupted("nsis: truncated stored header"));
        }
        let hb = arc[32..32 + header_size].to_vec();
        header_info = parse_header(&hb)?;
        source = Source::NonSolid {
            data_base: 32 + header_packed_len,
        };
    } else {
        if 32 + header_packed_len > arc.len() {
            return Err(Error::corrupted("nsis: truncated compressed header"));
        }
        let packed = &arc[32..32 + header_packed_len];
        let data_base = 32 + header_packed_len;
        if method == Method::Deflate {
            // Header DEFLATE is decoded in NSIS mode first (7-Zip
            // Open2), then standard; accept the first that parses.
            let mut last_err: Option<Error> = None;
            let mut got: Option<(Vec<u8>, HeaderInfo)> = None;
            for &nsis_stored in &[true, false] {
                match inflate_nsis_mode(packed, nsis_stored, Some(header_size)) {
                    Ok(hdr) => match parse_header(&hdr) {
                        Ok(info) => {
                            got = Some((hdr, info));
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    },
                    Err(e) => last_err = Some(e),
                }
            }
            let (_hdr, info) = got.ok_or_else(|| {
                last_err.unwrap_or_else(|| Error::corrupted("nsis: header decode failed"))
            })?;
            header_info = info;
        } else {
            let hb = decode_packed(packed, method, filter_flag, Some(header_size_u32), true)?;
            header_info = parse_header(&hb)?;
        }
        source = Source::NonSolid { data_base };
    }

    let nsis_deflate = header_info.detect.kind65 != NsisKind::Nsis3;

    // ---- dedup exact duplicates (same pos + reduced name), keeping
    // command order.  7-Zip dedups after sorting by Pos; the set of
    // kept entries is the same for exact duplicates. ----
    let mut seen: std::collections::HashSet<(u32, String, u32, bool)> =
        std::collections::HashSet::new();
    let mut kept: Vec<(RawItem, String)> = Vec::new();
    for item in header_info.items.into_iter() {
        let reduced = reduced_name(&item, &header_info.prefixes, stub.is_empty());
        let key = (
            item.pos,
            reduced.clone(),
            item.patch_size,
            item.is_uninstaller,
        );
        if !item.is_empty && !seen.insert(key) {
            continue;
        }
        kept.push((item, reduced));
    }

    // ---- extract data ----
    let mut entries: Vec<ParsedEntry> = Vec::with_capacity(kept.len());
    let mut total_size: u64 = 0;
    let mut total_packed: u64 = 0;
    for (item, reduced) in &kept {
        let extracted = match &source {
            Source::Solid(stream) => extract_solid(stream, header_size, item, &stub),
            Source::NonSolid { data_base } => {
                let ctx = NonSolidCtx {
                    arc,
                    data_base: *data_base,
                    method,
                    filter_flag,
                    nsis_deflate,
                };
                ctx.extract(item, &stub)
            }
        };
        let data_bytes = match extracted.data {
            Ok(v) => EntryData::Bytes(v),
            Err(e) => {
                let (msg, codec) = match &e {
                    Error::Codec { codec, message } => (message.clone(), Some(*codec)),
                    other => (other.to_string(), None),
                };
                EntryData::Err { msg, codec }
            }
        };
        let mut meta = EntryMetadata::file(reduced.clone());
        meta.kind = EntryKind::File;
        meta.size = extracted.size;
        meta.compressed_size = extracted.compressed_size;
        meta.times = FileTimes {
            mtime: filetime_to_unix(item.filetime),
            atime: 0,
            ctime: 0,
        };
        if let Some(attr) = item.attrib {
            meta.permissions = Permissions::regular(if attr & 1 != 0 { 0o444 } else { 0o644 });
        }
        meta.method = method.compression();
        if item.is_empty {
            meta.method = CompressionMethod::Store;
            meta.compressed_size = 0;
        }
        total_size += meta.size;
        total_packed += meta.compressed_size;
        entries.push(ParsedEntry {
            meta,
            data: data_bytes,
        });
    }

    let meta = ArchiveMetadata {
        format: Format::Nsis,
        total_size,
        compressed_size: total_packed,
        entry_count: entries.len() as u64,
        solid,
        ..Default::default()
    };
    Ok((entries, meta))
}

impl<R: Read + Seek> FormatReader for NsisReader<R> {
    fn next_entry(&mut self) -> Result<Option<EntryMetadata>> {
        if self.finished {
            return Ok(None);
        }
        let idx = self.current.map(|c| c + 1).unwrap_or(0);
        if idx >= self.entries.len() {
            self.finished = true;
            self.current = None;
            self.cursor = 0;
            return Ok(None);
        }
        self.current = Some(idx);
        self.cursor = 0;
        Ok(Some(self.entries[idx].meta.clone()))
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        let idx = self
            .current
            .ok_or_else(|| Error::invalid_state("no current nsis entry"))?;
        match &self.entries[idx].data {
            EntryData::Err { msg, codec } => Err(match codec {
                Some(c) => Error::codec(c, msg.clone()),
                None => Error::other(msg.clone()),
            }),
            EntryData::Bytes(data) => {
                let avail = &data[self.cursor.min(data.len())..];
                let n = buf.len().min(avail.len());
                buf[..n].copy_from_slice(&avail[..n]);
                self.cursor += n;
                Ok(n)
            }
        }
    }

    fn read_to_end(&mut self) -> Result<Vec<u8>> {
        let idx = self
            .current
            .ok_or_else(|| Error::invalid_state("no current nsis entry"))?;
        match &self.entries[idx].data {
            EntryData::Err { msg, codec } => Err(match codec {
                Some(c) => Error::codec(c, msg.clone()),
                None => Error::other(msg.clone()),
            }),
            EntryData::Bytes(data) => {
                let start = self.cursor.min(data.len());
                let out = data[start..].to_vec();
                self.cursor = data.len();
                Ok(out)
            }
        }
    }

    fn archive_metadata(&self) -> &ArchiveMetadata {
        &self.meta
    }
}

// ---------------------------------------------------------------------------
// Tests: synthetic NSIS builder
// ---------------------------------------------------------------------------

// NSIS 쓰기용 유니코드 문자열 표이다.
struct NsisUniTab {
    units: Vec<u16>,
}

impl NsisUniTab {
    fn new() -> Self {
        Self { units: vec![0] }
    }

    fn add_units(&mut self, u: &[u16]) -> u32 {
        let off = self.units.len() as u32;
        self.units.extend_from_slice(u);
        self.units.push(0);
        off
    }

    fn add_str(&mut self, s: &str) -> u32 {
        let u: Vec<u16> = s.encode_utf16().collect();
        self.add_units(&u)
    }

    fn bytes(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for u in &self.units {
            v.extend_from_slice(&u.to_le_bytes());
        }
        v
    }
}

fn nsis_var_uni(idx: u32) -> [u16; 2] {
    [
        3,
        ((idx & 0x7F) | (((idx >> 7) & 0x7F) << 8) | 0x8080) as u16,
    ]
}

fn nsis_put32(buf: &mut [u8], off: usize, x: u32) {
    buf[off..off + 4].copy_from_slice(&x.to_le_bytes());
}

// 헤더를 만든다. 항목 블록은 300바이트 위치에서 시작한다.
fn nsis_build_header(cmds: &[[u32; 7]], strings: &[u8]) -> Vec<u8> {
    let entries_off = 300usize;
    let strings_off = entries_off + cmds.len() * CMD_SIZE;
    let lang_off = strings_off + strings.len();
    let mut h = vec![0u8; lang_off];
    let blocks: [(u32, u32); 8] = [
        (300, 0),
        (300, 0),
        (entries_off as u32, cmds.len() as u32),
        (strings_off as u32, strings.len() as u32),
        (lang_off as u32, 0),
        (lang_off as u32, 0),
        (lang_off as u32, 0),
        (0, 0),
    ];
    for (i, (o, n)) in blocks.iter().enumerate() {
        nsis_put32(&mut h, 4 + i * 8, *o);
        nsis_put32(&mut h, 4 + i * 8 + 4, *n);
    }
    for (i, c) in cmds.iter().enumerate() {
        for j in 0..7 {
            nsis_put32(&mut h, entries_off + i * CMD_SIZE + 4 * j, c[j]);
        }
    }
    h[strings_off..strings_off + strings.len()].copy_from_slice(strings);
    h
}

fn nsis_cmd(id: u32, p: [u32; 6]) -> [u32; 7] {
    [id, p[0], p[1], p[2], p[3], p[4], p[5]]
}

fn nsis_unix_to_filetime(secs: i64) -> u64 {
    if secs <= 0 {
        0
    } else {
        ((secs + 11_644_473_600) as u64).saturating_mul(10_000_000)
    }
}

/// NSIS installer writer (stored header, stored data items, unicode strings).
pub struct NsisWriter<W: Write> {
    inner: Option<W>,
    meta: Option<EntryMetadata>,
    buf: Vec<u8>,
    entries: Vec<(EntryMetadata, Vec<u8>)>,
    finished: bool,
}

impl<W: Write> NsisWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner: Some(inner),
            meta: None,
            buf: Vec::new(),
            entries: Vec::new(),
            finished: false,
        }
    }

    fn write_archive(&mut self) -> Result<()> {
        let mut st = NsisUniTab::new();
        let mut cmds: Vec<[u32; 7]> = Vec::new();
        let mut items: Vec<u8> = Vec::new();
        let mut pos: u32 = 0;
        let mut cur_outdir: Option<String> = None;

        // 첫 문자열은 $INSTDIR 변수 문자열이어야 한다.
        let root_str = {
            let u = nsis_var_uni(VAR_INSTDIR).to_vec();
            st.add_units(&u)
        };
        cmds.push(nsis_cmd(EW_CREATEDIR, [root_str, 1, 0, 0, 0, 0]));
        cur_outdir = Some(String::new());

        for (meta, data) in &self.entries {
            if meta.kind == EntryKind::Directory {
                continue;
            }
            let trimmed = meta.name.trim_end_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let (dir, name) = match trimmed.rsplit_once('/') {
                Some((d, n)) => (d.to_string(), n.to_string()),
                None => (String::new(), trimmed.to_string()),
            };
            if cur_outdir.as_deref() != Some(dir.as_str()) {
                let mut units = nsis_var_uni(VAR_INSTDIR).to_vec();
                if !dir.is_empty() {
                    let path = format!("\\{}", dir.replace('/', "\\"));
                    units.extend(path.encode_utf16());
                }
                let s = st.add_units(&units);
                cmds.push(nsis_cmd(EW_CREATEDIR, [s, 1, 0, 0, 0, 0]));
                cur_outdir = Some(dir.clone());
            }
            let s_name = st.add_str(&name);
            let ft = nsis_unix_to_filetime(meta.times.mtime);
            cmds.push(nsis_cmd(
                EW_EXTRACTFILE,
                [0, s_name, pos, ft as u32, (ft >> 32) as u32, 0],
            ));
            let mode = meta.permissions.0 & 0o777;
            if mode != 0 && mode & 0o200 == 0 {
                cmds.push(nsis_cmd(EW_SETFILEATTRIBUTES, [s_name, 1, 0, 0, 0, 0]));
            }
            items.extend_from_slice(&(data.len() as u32).to_le_bytes());
            items.extend_from_slice(data);
            pos += 4 + data.len() as u32;
        }

        let header = nsis_build_header(&cmds, &st.bytes());
        let header_size = header.len() as u32;
        let arc_size = 28 + 4 + header_size + items.len() as u32 + 4;
        let mut out = vec![0u8; 512];
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&SIGNATURE);
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&arc_size.to_le_bytes());
        out.extend_from_slice(&header_size.to_le_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&items);
        out.extend_from_slice(&0u32.to_le_bytes());

        let w = self.inner.as_mut().unwrap();
        w.write_all(&out)?;
        w.flush()?;
        Ok(())
    }
}

impl<W: Write> crate::format::FormatWriter for NsisWriter<W> {
    fn start_entry(&mut self, meta: &EntryMetadata) -> Result<()> {
        self.meta = Some(meta.clone());
        self.buf.clear();
        Ok(())
    }

    fn write(&mut self, buf: &[u8]) -> Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn finish_entry(&mut self) -> Result<()> {
        let meta = self
            .meta
            .take()
            .ok_or_else(|| Error::invalid_state("nsis writer: no current entry"))?;
        let data = if meta.kind == EntryKind::Directory {
            Vec::new()
        } else {
            std::mem::take(&mut self.buf)
        };
        self.entries.push((meta, data));
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.write_archive()?;
        self.inner.as_mut().unwrap().flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    fn w32(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_le_bytes());
    }
    fn put32(buf: &mut [u8], off: usize, x: u32) {
        buf[off..off + 4].copy_from_slice(&x.to_le_bytes());
    }
    fn cmd(id: u32, p: [u32; 6]) -> [u32; 7] {
        [id, p[0], p[1], p[2], p[3], p[4], p[5]]
    }
    fn var_ansi(idx: u32) -> Vec<u8> {
        // NSIS-2 ANSI var escape: 253, low7 (0x80 if zero), 0x80|high7
        let mut c0 = (idx & 0x7F) as u8;
        if c0 == 0 {
            c0 = 0x80;
        }
        vec![253, c0, 0x80 | (((idx >> 7) & 0x7F) as u8)]
    }
    fn ft_unix(secs: i64) -> u64 {
        ((secs + 11_644_473_600) as u64) * 10_000_000
    }

    struct StrTab {
        data: Vec<u8>,
    }
    impl StrTab {
        fn new() -> Self {
            Self { data: vec![0] }
        }
        fn add(&mut self, bytes: &[u8]) -> u32 {
            let off = self.data.len() as u32;
            self.data.extend_from_slice(bytes);
            self.data.push(0);
            off
        }
        fn add_str(&mut self, s: &str) -> u32 {
            self.add(s.as_bytes())
        }
    }

    fn build_header(cmds: &[[u32; 7]], strings: &[u8]) -> Vec<u8> {
        let entries_off = 300usize;
        let strings_off = entries_off + cmds.len() * CMD_SIZE;
        let lang_off = strings_off + strings.len();
        let mut h = vec![0u8; lang_off];
        // 8 block headers at offset 4, each (offset,num)
        let blocks: [(u32, u32); 8] = [
            (300, 0),
            (300, 0),
            (entries_off as u32, cmds.len() as u32),
            (strings_off as u32, strings.len() as u32),
            (lang_off as u32, 0),
            (lang_off as u32, 0),
            (lang_off as u32, 0),
            (0, 0),
        ];
        for (i, (o, n)) in blocks.iter().enumerate() {
            put32(&mut h, 4 + i * 8, *o);
            put32(&mut h, 4 + i * 8 + 4, *n);
        }
        for (i, c) in cmds.iter().enumerate() {
            for j in 0..7 {
                put32(&mut h, entries_off + i * CMD_SIZE + 4 * j, c[j]);
            }
        }
        h[strings_off..strings_off + strings.len()].copy_from_slice(strings);
        h
    }

    fn firstheader(flags: u32, header_size: u32, arc_size: u32) -> Vec<u8> {
        let mut v = Vec::new();
        w32(&mut v, flags);
        v.extend_from_slice(&SIGNATURE);
        w32(&mut v, header_size);
        w32(&mut v, arc_size);
        v
    }

    fn hello_data() -> Vec<u8> {
        b"Hello NSIS world!\n".to_vec()
    }
    fn root_data() -> Vec<u8> {
        b"root file contents here".to_vec()
    }

    // Commands:
    //  SetOutPath $INSTDIR\subdir ; File hello.txt (readonly attr)
    //  SetOutPath $INSTDIR        ; File root.txt
    //  FileOpen/FileClose empty.txt
    // Data items (in order): hello item at pos 0, root item at
    // `pos_root` (caller depends on how the hello item is stored).
    fn sample_parts(pos_root: u32) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let hello = hello_data();
        let root = root_data();
        let mut st = StrTab::new();
        let mut subdir = var_ansi(VAR_INSTDIR);
        subdir.extend_from_slice(b"\\subdir");
        let s_subdir = st.add(&subdir);
        let s_hello = st.add_str("hello.txt");
        let s_instdir = st.add(&var_ansi(VAR_INSTDIR));
        let s_root = st.add_str("root.txt");
        let s_empty = st.add_str("empty.txt");
        let ft = ft_unix(1_577_836_800);
        let cmds = vec![
            cmd(EW_CREATEDIR, [s_subdir, 1, 0, 0, 0, 0]),
            cmd(
                EW_EXTRACTFILE,
                [0, s_hello, 0, ft as u32, (ft >> 32) as u32, 0],
            ),
            cmd(EW_SETFILEATTRIBUTES, [s_hello, 1, 0, 0, 0, 0]),
            cmd(EW_CREATEDIR, [s_instdir, 1, 0, 0, 0, 0]),
            cmd(EW_EXTRACTFILE, [0, s_root, pos_root, 0, 0, 0]),
            cmd(EW_FOPEN, [0, 1 << 30, 2, s_empty, 0, 0]),
            cmd(EW_FCLOSE, [0, 0, 0, 0, 0, 0]),
        ];
        let header = build_header(&cmds, &st.data);
        (header, hello, root)
    }

    fn stored_pos_root() -> u32 {
        4 + hello_data().len() as u32
    }

    fn build_stored() -> Vec<u8> {
        let (header, hello, root) = sample_parts(stored_pos_root());
        let mut items = Vec::new();
        w32(&mut items, hello.len() as u32);
        items.extend_from_slice(&hello);
        w32(&mut items, root.len() as u32);
        items.extend_from_slice(&root);
        let header_size = header.len() as u32;
        let arc_size = 28 + 4 + header_size + items.len() as u32 + 4;
        let mut out = firstheader(0, header_size, arc_size);
        w32(&mut out, header_size); // stored-header length field
        out.extend_from_slice(&header);
        out.extend_from_slice(&items);
        w32(&mut out, 0); // arc CRC (not verified)
        out
    }

    fn collect(r: &mut NsisReader<Cursor<Vec<u8>>>) -> Vec<(EntryMetadata, Vec<u8>)> {
        let mut v = Vec::new();
        while let Some(m) = r.next_entry().unwrap() {
            let data = r.read_to_end().unwrap();
            v.push((m, data));
        }
        v
    }

    #[test]
    fn stored_header_lists_and_extracts() {
        let arc = build_stored();
        let mut r = NsisReader::new(Cursor::new(arc)).unwrap();
        assert_eq!(r.archive_metadata().format, Format::Nsis);
        assert!(!r.archive_metadata().solid);
        let entries = collect(&mut r);
        assert_eq!(
            entries.len(),
            3,
            "entries: {:?}",
            entries.iter().map(|e| &e.0.name).collect::<Vec<_>>()
        );
        assert_eq!(entries[0].0.name, "subdir/hello.txt");
        assert_eq!(entries[0].1, b"Hello NSIS world!\n");
        assert_eq!(entries[0].0.size, 18);
        assert_eq!(entries[0].0.times.mtime, 1_577_836_800);
        assert_eq!(entries[0].0.permissions.mode_bits(), 0o444);
        assert_eq!(entries[1].0.name, "root.txt");
        assert_eq!(entries[1].1, b"root file contents here");
        assert_eq!(entries[2].0.name, "empty.txt");
        assert_eq!(entries[2].1.len(), 0);
        assert_eq!(entries[2].0.kind, EntryKind::File);
        // End of archive is sticky, not a restart.
        assert!(r.next_entry().unwrap().is_none());
        assert!(r.next_entry().unwrap().is_none());
    }

    #[test]
    fn read_in_chunks() {
        let arc = build_stored();
        let mut r = NsisReader::new(Cursor::new(arc)).unwrap();
        let m = r.next_entry().unwrap().unwrap();
        assert_eq!(m.name, "subdir/hello.txt");
        let mut buf = [0u8; 5];
        let mut got = Vec::new();
        loop {
            let n = r.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, b"Hello NSIS world!\n");
        // read before next_entry is an explicit state error
        let mut r2 = NsisReader::new(Cursor::new(build_stored())).unwrap();
        assert!(r2.read(&mut buf).is_err());
        let _ = r2.next_entry().unwrap();
        assert!(r2.next_entry().unwrap().is_some());
    }

    #[test]
    fn bad_magic_is_rejected() {
        assert!(NsisReader::new(Cursor::new(vec![0u8; 600])).is_err());
        assert!(NsisReader::new(Cursor::new(Vec::new())).is_err());
    }

    #[test]
    fn solid_deflate_extracts() {
        let (header, hello, root) = sample_parts(stored_pos_root());
        // solid stream: [header_size][header][u32 len+data][u32 len+data]
        let mut stream = Vec::new();
        w32(&mut stream, header.len() as u32);
        stream.extend_from_slice(&header);
        w32(&mut stream, hello.len() as u32);
        stream.extend_from_slice(&hello);
        w32(&mut stream, root.len() as u32);
        stream.extend_from_slice(&root);
        let mut enc =
            crate::codec::deflate::DeflateEncoder::new(Vec::new(), 6);
        enc.write_all(&stream).unwrap();
        let comp = enc.finish().unwrap();
        let arc_size = 28 + comp.len() as u32 + 4;
        let mut out = firstheader(0, header.len() as u32, arc_size);
        out.extend_from_slice(&comp);
        w32(&mut out, 0);
        let mut r = NsisReader::new(Cursor::new(out)).unwrap();
        assert!(r.archive_metadata().solid);
        let entries = collect(&mut r);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0.name, "subdir/hello.txt");
        assert_eq!(entries[0].1, hello);
        assert_eq!(entries[1].0.name, "root.txt");
        assert_eq!(entries[1].1, root);
        assert_eq!(entries[2].1.len(), 0);
    }

    #[test]
    fn nonsolid_deflate_extracts() {
        let hello0 = hello_data();
        let mut enc =
            crate::codec::deflate::DeflateEncoder::new(Vec::new(), 6);
        enc.write_all(&hello0).unwrap();
        let comp_hello = enc.finish().unwrap();
        let (header, hello, root) = sample_parts(4 + comp_hello.len() as u32);
        // header as its own compressed item
        let mut enc =
            crate::codec::deflate::DeflateEncoder::new(Vec::new(), 6);
        enc.write_all(&header).unwrap();
        let comp_header = enc.finish().unwrap();
        let mut items = Vec::new();
        w32(&mut items, MASK_COMPRESSED | comp_hello.len() as u32);
        items.extend_from_slice(&comp_hello);
        w32(&mut items, root.len() as u32);
        items.extend_from_slice(&root);
        let arc_size = 28 + 4 + comp_header.len() as u32 + items.len() as u32 + 4;
        let mut out = firstheader(0, header.len() as u32, arc_size);
        w32(&mut out, MASK_COMPRESSED | comp_header.len() as u32);
        out.extend_from_slice(&comp_header);
        out.extend_from_slice(&items);
        w32(&mut out, 0);
        let mut r = NsisReader::new(Cursor::new(out)).unwrap();
        assert!(!r.archive_metadata().solid);
        let entries = collect(&mut r);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0.name, "subdir/hello.txt");
        assert_eq!(entries[0].1, hello);
        assert_eq!(entries[0].0.method, CompressionMethod::Deflate);
        assert_eq!(entries[1].1, root);
    }

    #[test]
    fn nsis_deflate_stored_blocks() {
        // Build a raw DEFLATE stream by hand in NSIS stored form:
        // one final stored block (BFINAL=1, BTYPE=00), byte aligned,
        // LEN=5, then the 5 data bytes with NO NLEN field.
        // bits LSB-first: byte0 = 1 + (0<<1) = 0b00000001, pad to byte.
        let payload = b"ABCDE";
        let mut comp = vec![1u8, 5, 0];
        comp.extend_from_slice(payload);
        let out = inflate_own(&comp, true, Some(5)).unwrap();
        assert_eq!(out, payload);
        // standard decoder must reject the NSIS form (it wants NLEN)
        assert!(inflate_own(&comp, false, Some(5)).is_err());
        // and a full non-solid archive whose header item uses it:
        let hello0 = hello_data();
        let mut comp_hello = vec![1u8];
        comp_hello.extend_from_slice(&(hello0.len() as u16).to_le_bytes());
        comp_hello.extend_from_slice(&hello0);
        let (header, hello, root) = sample_parts(4 + comp_hello.len() as u32);
        // deflate the header in standard form with the own encoder (no stored
        // blocks expected); the hello file item uses NSIS stored.
        let mut enc =
            crate::codec::deflate::DeflateEncoder::new(Vec::new(), 6);
        enc.write_all(&header).unwrap();
        let comp_header = enc.finish().unwrap();
        let mut items = Vec::new();
        w32(&mut items, MASK_COMPRESSED | comp_hello.len() as u32);
        items.extend_from_slice(&comp_hello);
        w32(&mut items, root.len() as u32);
        items.extend_from_slice(&root);
        let arc_size = 28 + 4 + comp_header.len() as u32 + items.len() as u32 + 4;
        let mut out = firstheader(0, header.len() as u32, arc_size);
        w32(&mut out, MASK_COMPRESSED | comp_header.len() as u32);
        out.extend_from_slice(&comp_header);
        out.extend_from_slice(&items);
        w32(&mut out, 0);
        let mut r = NsisReader::new(Cursor::new(out)).unwrap();
        let entries = collect(&mut r);
        assert_eq!(entries[0].1, hello);
        assert_eq!(entries[1].1, root);
    }

    #[test]
    #[cfg(feature = "lzma")]
    fn nonsolid_lzma_extracts() {
        let params = LzmaParams::default();
        let pack = |data: &[u8]| -> Vec<u8> {
            let raw = crate::codec::lzma::encode_raw(data, &params).unwrap();
            let mut v = Vec::new();
            v.extend_from_slice(&params.to_props());
            v.extend_from_slice(&raw);
            v
        };
        let comp_hello = pack(&hello_data());
        let (header, hello, root) = sample_parts(4 + comp_hello.len() as u32);
        let comp_header = pack(&header);
        // Detection follows 7-Zip's IsLZMA heuristic; lzma-rs output
        // for this header happens to satisfy it (byte 6 < 0x80).
        if !(comp_header.len() >= 7
            && comp_header[0] == 0x5D
            && comp_header[5] == 0
            && (comp_header[6] & 0x80) == 0)
        {
            // skip rather than assert a property of the test encoder
            return;
        }
        let mut items = Vec::new();
        w32(&mut items, MASK_COMPRESSED | comp_hello.len() as u32);
        items.extend_from_slice(&comp_hello);
        w32(&mut items, root.len() as u32);
        items.extend_from_slice(&root);
        let arc_size = 28 + 4 + comp_header.len() as u32 + items.len() as u32 + 4;
        let mut out = firstheader(0, header.len() as u32, arc_size);
        w32(&mut out, MASK_COMPRESSED | comp_header.len() as u32);
        out.extend_from_slice(&comp_header);
        out.extend_from_slice(&items);
        w32(&mut out, 0);
        let mut r = NsisReader::new(Cursor::new(out)).unwrap();
        let entries = collect(&mut r);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].1, hello);
        assert_eq!(entries[1].1, root);
    }

    #[test]
    fn bcj_x86_roundtrip() {
        // 호출과 점프 바이트가 섞인 자료를 BCJ로 변환하고 되돌립니다.
        let mut data = Vec::new();
        data.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]);
        data.extend_from_slice(b"hello");
        data.extend_from_slice(&[0xE9, 0xFF, 0xFF, 0xFF, 0xFF]);
        data.extend_from_slice(&[0xE8, 0x10, 0x00, 0x00, 0x00]);
        data.extend_from_slice(&[0x00, 0xE8, 0x01, 0x02, 0x03, 0x04, 0x00]);
        data.extend_from_slice(&[0xE8u8; 20]);
        data.extend_from_slice(b"tail");
        let original = data.clone();
        bcj_x86_convert(&mut data, true);
        bcj_x86_convert(&mut data, false);
        assert_eq!(data, original);
    }

    #[test]
    #[cfg(feature = "lzma")]
    fn nonsolid_lzma_bcj_extracts() {
        // BCJ로 변환한 뒤 LZMA로 압축한 항목을 풀어 확인합니다.
        let params = LzmaParams::default();
        let pack_bcj = |data: &[u8]| -> Vec<u8> {
            let mut encoded = data.to_vec();
            bcj_x86_convert(&mut encoded, true);
            let raw = crate::codec::lzma::encode_raw(&encoded, &params).unwrap();
            let mut v = vec![1u8];
            v.extend_from_slice(&params.to_props());
            v.extend_from_slice(&raw);
            v
        };
        let comp_hello = pack_bcj(&hello_data());
        let (header, hello, root) = sample_parts(4 + comp_hello.len() as u32);
        let comp_header = pack_bcj(&header);
        if !(comp_header.len() >= 8
            && comp_header[1] == 0x5D
            && comp_header[6] == 0
            && (comp_header[7] & 0x80) == 0)
        {
            return;
        }
        let mut items = Vec::new();
        w32(&mut items, MASK_COMPRESSED | comp_hello.len() as u32);
        items.extend_from_slice(&comp_hello);
        w32(&mut items, root.len() as u32);
        items.extend_from_slice(&root);
        let arc_size = 28 + 4 + comp_header.len() as u32 + items.len() as u32 + 4;
        let mut out = firstheader(0, header.len() as u32, arc_size);
        w32(&mut out, MASK_COMPRESSED | comp_header.len() as u32);
        out.extend_from_slice(&comp_header);
        out.extend_from_slice(&items);
        w32(&mut out, 0);
        let mut r = NsisReader::new(Cursor::new(out)).unwrap();
        let entries = collect(&mut r);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].1, hello);
        assert_eq!(entries[1].1, root);
    }

    // Convert a standard bzip2 stream to the NSIS variant at bit
    // level: strip the BZh header, per-block 48-bit magic + CRC and
    // the randomised bit, emit 8-bit 0x31 block markers, the block
    // payload bits verbatim, and an 8-bit 0x17 end marker.
    fn to_nsis_bzip2(std: &[u8]) -> Vec<u8> {
        assert_eq!(&std[0..3], b"BZh");
        fn find_magic(data: &[u8], from: usize) -> (usize, bool) {
            let mut p = from;
            loop {
                let is_block = (0..48)
                    .all(|k| get_bits_msb(data, p + k, 1) == get_bits_msb(&BZ_BLOCK_MAGIC, k, 1));
                if is_block {
                    return (p, false);
                }
                let is_eos = (0..48)
                    .all(|k| get_bits_msb(data, p + k, 1) == get_bits_msb(&BZ_EOS_MAGIC, k, 1));
                if is_eos {
                    return (p, true);
                }
                p += 1;
            }
        }
        let mut out_bits: Vec<u8> = Vec::new();
        let mut acc: u64 = 0;
        let mut acc_bits: u32 = 0;
        let push_val =
            |v: u32, n: u32, out_bits: &mut Vec<u8>, acc: &mut u64, acc_bits: &mut u32| {
                acc_push(out_bits, acc, acc_bits, v, n);
            };
        let mut pos = 32usize; // skip BZh<level>
        loop {
            let (magic_pos, is_eos) = find_magic(std, pos);
            assert_eq!(magic_pos, pos, "magic not at expected bit position");
            if is_eos {
                push_val(0x17, 8, &mut out_bits, &mut acc, &mut acc_bits);
                break;
            }
            pos += 48 + 32; // magic + block CRC
            assert_eq!(get_bits_msb(std, pos, 1), 0, "randomised bit set");
            pos += 1;
            let payload_start = pos;
            let (next_magic, _) = find_magic(std, payload_start);
            push_val(0x31, 8, &mut out_bits, &mut acc, &mut acc_bits);
            // copy payload bits verbatim
            let seg = bits_to_bytes_from(std, payload_start, next_magic - payload_start, false);
            // seg is byte-packed payload; push its bits (except final
            // padding bits beyond the segment length)
            let seg_bits = next_magic - payload_start;
            let mut done = 0usize;
            for &b in &seg {
                let take = (seg_bits - done).min(8);
                if take == 0 {
                    break;
                }
                let v = ((b >> (8 - take)) & (((1u32 << take) - 1) as u8)) as u32;
                push_val(v, take as u32, &mut out_bits, &mut acc, &mut acc_bits);
                done += take;
            }
            pos = next_magic;
        }
        if acc_bits > 0 {
            out_bits.push(((acc << (8 - acc_bits)) & 0xFF) as u8);
        }
        out_bits
    }

    fn bz_compress(data: &[u8], level: u32) -> Vec<u8> {
        let mut enc = crate::codec::bzip2::BzEncoder::new(Vec::new(), level);
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn nsis_bzip2_blocks_decode() {
        // single block
        let small = b"hello bzip2 nsis world, hello hello hello!".to_vec();
        let nsis = to_nsis_bzip2(&bz_compress(&small, 9));
        assert_eq!(decode_nsis_bzip2(&nsis, Some(small.len())).unwrap(), small);
        // multiple blocks (level 1 => 100k blocks), ~250k of data
        let mut big = Vec::new();
        let pat = b"the quick brown fox jumps over the lazy dog. ";
        while big.len() < 250_000 {
            big.extend_from_slice(pat);
        }
        let nsis = to_nsis_bzip2(&bz_compress(&big, 1));
        assert_eq!(decode_nsis_bzip2(&nsis, Some(big.len())).unwrap(), big);
    }

    #[test]
    fn nonsolid_bzip2_archive_extracts() {
        let comp_hello = to_nsis_bzip2(&bz_compress(&hello_data(), 9));
        let (header, hello, root) = sample_parts(4 + comp_hello.len() as u32);
        let comp_header = to_nsis_bzip2(&bz_compress(&header, 9));
        if !(comp_header.len() >= 2 && comp_header[0] == 0x31 && comp_header[1] < 14) {
            return;
        }
        let mut items = Vec::new();
        w32(&mut items, MASK_COMPRESSED | comp_hello.len() as u32);
        items.extend_from_slice(&comp_hello);
        w32(&mut items, root.len() as u32);
        items.extend_from_slice(&root);
        let arc_size = 28 + 4 + comp_header.len() as u32 + items.len() as u32 + 4;
        let mut out = firstheader(0, header.len() as u32, arc_size);
        w32(&mut out, MASK_COMPRESSED | comp_header.len() as u32);
        out.extend_from_slice(&comp_header);
        out.extend_from_slice(&items);
        w32(&mut out, 0);
        let mut r = NsisReader::new(Cursor::new(out)).unwrap();
        let entries = collect(&mut r);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].1, hello);
        assert_eq!(entries[0].0.method, CompressionMethod::BZip2);
        assert_eq!(entries[1].1, root);
    }

    #[test]
    fn unicode_nsis3_stored_extracts() {
        // Unicode string table, NSIS-3 escapes: [3, encoded-var]
        fn var_uni(idx: u32) -> [u16; 2] {
            [
                3,
                ((idx & 0x7F) | (((idx >> 7) & 0x7F) << 8) | 0x8080) as u16,
            ]
        }
        struct UniTab {
            units: Vec<u16>,
        }
        impl UniTab {
            fn new() -> Self {
                Self { units: vec![0] }
            }
            fn add_units(&mut self, u: &[u16]) -> u32 {
                let off = self.units.len() as u32;
                self.units.extend_from_slice(u);
                self.units.push(0);
                off
            }
            fn add_str(&mut self, s: &str) -> u32 {
                let u: Vec<u16> = s.encode_utf16().collect();
                self.add_units(&u)
            }
            fn bytes(&self) -> Vec<u8> {
                let mut v = Vec::new();
                for u in &self.units {
                    v.extend_from_slice(&u.to_le_bytes());
                }
                v
            }
        }
        let data0 = b"unicode hello".to_vec();
        let data1 = b"deep data".to_vec();
        let mut st = UniTab::new();
        // first string is the $INSTDIR var string so the NSIS-3
        // detection scan (0, VAR, 0x8080-tagged number) fires
        let mut usub = var_uni(VAR_INSTDIR).to_vec();
        usub.extend("\\usub".encode_utf16());
        let s_usub = st.add_units(&usub);
        let s_f0 = st.add_str("ufile.txt");
        let mut deep = var_uni(VAR_OUTDIR).to_vec();
        deep.extend("\\deep".encode_utf16());
        let s_deep = st.add_units(&deep);
        let s_f1 = st.add_str("ufile2.txt");
        let pos1 = 4 + data0.len() as u32;
        let cmds = vec![
            cmd(EW_CREATEDIR, [s_usub, 1, 0, 0, 0, 0]),
            cmd(EW_EXTRACTFILE, [0, s_f0, 0, 0, 0, 0]),
            cmd(EW_CREATEDIR, [s_deep, 1, 0, 0, 0, 0]),
            cmd(EW_EXTRACTFILE, [0, s_f1, pos1, 0, 0, 0]),
        ];
        let header = build_header(&cmds, &st.bytes());
        let mut items = Vec::new();
        w32(&mut items, data0.len() as u32);
        items.extend_from_slice(&data0);
        w32(&mut items, data1.len() as u32);
        items.extend_from_slice(&data1);
        let header_size = header.len() as u32;
        let arc_size = 28 + 4 + header_size + items.len() as u32 + 4;
        let mut out = firstheader(0, header_size, arc_size);
        w32(&mut out, header_size);
        out.extend_from_slice(&header);
        out.extend_from_slice(&items);
        w32(&mut out, 0);
        let mut r = NsisReader::new(Cursor::new(out)).unwrap();
        let entries = collect(&mut r);
        assert_eq!(
            entries.len(),
            2,
            "entries: {:?}",
            entries.iter().map(|e| &e.0.name).collect::<Vec<_>>()
        );
        assert_eq!(entries[0].0.name, "usub/ufile.txt");
        assert_eq!(entries[0].1, data0);
        assert_eq!(entries[1].0.name, "usub/deep/ufile2.txt");
        assert_eq!(entries[1].1, data1);
    }

    #[test]
    fn sfx_offset_is_found() {
        // 1024 bytes of PE-like padding before the archive.
        let mut arc = vec![0u8; 1024];
        arc.extend_from_slice(&build_stored());
        let mut r = NsisReader::new(Cursor::new(arc)).unwrap();
        let entries = collect(&mut r);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].0.name, "subdir/hello.txt");
    }
    #[test]
    fn writer_roundtrip() {
        // 자체 쓰기로 만든 NSIS를 다시 읽습니다.
        let mut writer =
            crate::ArchiveWriter::create_in_memory(crate::WriteOptions::new(Format::Nsis)).unwrap();
        writer.add_data("hello.txt", b"hello nsis world").unwrap();
        writer.add_data("dir/big.bin", &vec![3u8; 5000]).unwrap();
        writer.add_data("dir/empty.bin", b"").unwrap();
        writer.add_data("a/b/c.txt", b"nested data").unwrap();
        writer.add_data("문서.txt", "한글 이름 자료".as_bytes()).unwrap();
        let bytes = writer.finish_to_vec().unwrap();
        let mut reader = NsisReader::new(Cursor::new(bytes)).unwrap();
        let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
        while let Some(meta) = reader.next_entry().unwrap() {
            let data = reader.read_to_end().unwrap();
            seen.push((meta.name.clone(), data));
        }
        assert!(seen.iter().any(|(n, d)| n == "hello.txt" && d == b"hello nsis world"), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "dir/big.bin" && d.len() == 5000 && d.iter().all(|v| *v == 3)), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "dir/empty.bin" && d.is_empty()), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "a/b/c.txt" && d == b"nested data"), "{seen:?}");
        assert!(seen.iter().any(|(n, d)| n == "문서.txt" && d == "한글 이름 자료".as_bytes()), "{seen:?}");
    }

}
