//! 파일/폴더 선택 대화 상자.
//!
//! rfd 크레이트를 쓰지 않고 Win32 공용 대화상자(OPENFILENAMEW,
//! SHBrowseForFolderW)를 직접 호출한다.

use std::path::PathBuf;

#[derive(Default)]
pub struct FileDialog {
    title: Option<String>,
    directory: Option<PathBuf>,
    file_name: Option<String>,
    filters: Vec<(String, Vec<String>)>,
}

impl FileDialog {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }
    pub fn set_directory(mut self, directory: impl AsRef<std::path::Path>) -> Self {
        self.directory = Some(directory.as_ref().to_path_buf());
        self
    }
    pub fn set_file_name(mut self, name: impl Into<String>) -> Self {
        self.file_name = Some(name.into());
        self
    }
    pub fn add_filter(mut self, name: &str, extensions: &[&str]) -> Self {
        self.filters
            .push((name.to_owned(), extensions.iter().map(|e| (*e).to_owned()).collect()));
        self
    }
    pub fn pick_file(self) -> Option<PathBuf> {
        show_open(&self, false).and_then(|mut v| if v.is_empty() { None } else { Some(v.remove(0)) })
    }
    pub fn pick_files(self) -> Option<Vec<PathBuf>> {
        show_open(&self, true)
    }
    pub fn pick_folder(self) -> Option<PathBuf> {
        show_folder(&self)
    }
    pub fn save_file(self) -> Option<PathBuf> {
        show_save(&self)
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn filter_string(filters: &[(String, Vec<String>)]) -> Vec<u16> {
    let mut out = Vec::new();
    if filters.is_empty() {
        out.extend(wide("모든 파일 (*.*)"));
        out.extend(wide("*.*"));
    } else {
        for (name, exts) in filters {
            out.extend(wide(name));
            let pattern = exts
                .iter()
                .map(|e| if e == "*" { "*.*".to_owned() } else { format!("*.{e}") })
                .collect::<Vec<_>>()
                .join(";");
            out.extend(wide(&pattern));
        }
    }
    out.push(0);
    out
}

fn segments(buffer: &[u16]) -> Vec<String> {
    let mut result = Vec::new();
    let mut start = 0usize;
    for (index, &unit) in buffer.iter().enumerate() {
        if unit == 0 {
            if index == start {
                break;
            }
            result.push(
                String::from_utf16_lossy(&buffer[start..index]),
            );
            start = index + 1;
        }
    }
    result
}

#[cfg(windows)]
fn show_open(dialog: &FileDialog, multiple: bool) -> Option<Vec<PathBuf>> {
    use crate::winffi::{
        GetOpenFileNameW, OFN_ALLOWMULTISELECT, OFN_ENABLESIZING, OFN_EXPLORER, OFN_FILEMUSTEXIST,
        OFN_HIDEREADONLY, OPENFILENAMEW,
    };
    let filter = filter_string(&dialog.filters);
    let title = dialog.title.as_deref().map(wide);
    let initial_dir = dialog.directory.as_deref().map(|p| wide(&p.to_string_lossy()));
    let mut file_buffer = vec![0u16; 65536];
    if let Some(name) = &dialog.file_name {
        let name_wide = wide(name);
        let count = name_wide.len().min(file_buffer.len());
        file_buffer[..count].copy_from_slice(&name_wide[..count]);
    }
    let mut flags = OFN_EXPLORER | OFN_HIDEREADONLY | OFN_ENABLESIZING;
    if multiple {
        flags |= OFN_ALLOWMULTISELECT;
    } else {
        flags |= OFN_FILEMUSTEXIST;
    }
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: std::ptr::null_mut(),
        hInstance: std::ptr::null_mut(),
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: std::ptr::null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buffer.as_mut_ptr(),
        nMaxFile: file_buffer.len() as u32,
        lpstrFileTitle: std::ptr::null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: initial_dir.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
        lpstrTitle: title.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
        Flags: flags,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: std::ptr::null(),
        lCustData: 0,
        lpfnHook: None,
        lpTemplateName: std::ptr::null(),
        pvReserved: std::ptr::null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };
    // SAFETY: 구조체의 모든 포인터는 호출이 끝날 때까지 살아 있고 버퍼는 충분하다.
    if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
        return None;
    }
    let parts = segments(&file_buffer);
    if parts.is_empty() {
        return None;
    }
    if multiple && parts.len() > 1 {
        // 멀티 선택: 첫 조각은 폴더, 나머지는 파일 이름이다.
        let dir = PathBuf::from(&parts[0]);
        return Some(parts[1..].iter().map(|name| dir.join(name)).collect());
    }
    Some(vec![PathBuf::from(&parts[0])])
}

#[cfg(not(windows))]
fn show_open(_dialog: &FileDialog, _multiple: bool) -> Option<Vec<PathBuf>> {
    None
}

#[cfg(windows)]
fn show_save(dialog: &FileDialog) -> Option<PathBuf> {
    use crate::winffi::{
        GetSaveFileNameW, OFN_ENABLESIZING, OFN_EXPLORER, OFN_HIDEREADONLY, OFN_OVERWRITEPROMPT,
        OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    let filter = filter_string(&dialog.filters);
    let title = dialog.title.as_deref().map(wide);
    let initial_dir = dialog.directory.as_deref().map(|p| wide(&p.to_string_lossy()));
    let mut file_buffer = vec![0u16; 4096];
    if let Some(name) = &dialog.file_name {
        let name_wide = wide(name);
        let count = name_wide.len().min(file_buffer.len());
        file_buffer[..count].copy_from_slice(&name_wide[..count]);
    }
    let def_ext = dialog
        .filters
        .first()
        .and_then(|(_, exts)| exts.first())
        .filter(|e| !e.is_empty() && *e != "*")
        .map(|e| wide(e));
    let mut ofn = OPENFILENAMEW {
        lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: std::ptr::null_mut(),
        hInstance: std::ptr::null_mut(),
        lpstrFilter: filter.as_ptr(),
        lpstrCustomFilter: std::ptr::null_mut(),
        nMaxCustFilter: 0,
        nFilterIndex: 1,
        lpstrFile: file_buffer.as_mut_ptr(),
        nMaxFile: file_buffer.len() as u32,
        lpstrFileTitle: std::ptr::null_mut(),
        nMaxFileTitle: 0,
        lpstrInitialDir: initial_dir.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
        lpstrTitle: title.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
        Flags: OFN_EXPLORER | OFN_HIDEREADONLY | OFN_ENABLESIZING | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST,
        nFileOffset: 0,
        nFileExtension: 0,
        lpstrDefExt: def_ext.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
        lCustData: 0,
        lpfnHook: None,
        lpTemplateName: std::ptr::null(),
        pvReserved: std::ptr::null_mut(),
        dwReserved: 0,
        FlagsEx: 0,
    };
    // SAFETY: 구조체의 모든 포인터는 호출이 끝날 때까지 살아 있고 버퍼는 충분하다.
    if unsafe { GetSaveFileNameW(&mut ofn) } == 0 {
        return None;
    }
    segments(&file_buffer)
        .into_iter()
        .next()
        .map(PathBuf::from)
}

#[cfg(not(windows))]
fn show_save(_dialog: &FileDialog) -> Option<PathBuf> {
    None
}

#[cfg(windows)]
fn show_folder(dialog: &FileDialog) -> Option<PathBuf> {
    use crate::winffi::{
        BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW, COINIT_APARTMENTTHREADED,
        CoInitializeEx, CoTaskMemFree, SHBrowseForFolderW, SHGetPathFromIDListW,
    };
    // SAFETY: COM 초기화는 실패해도(다른 아파트 모드) 대화 상자를 열 수 있다.
    unsafe {
        CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED);
    }
    let title = dialog.title.as_deref().map(wide);
    let mut display = vec![0u16; 260];
    let browse = BROWSEINFOW {
        hwndOwner: std::ptr::null_mut(),
        pidlRoot: std::ptr::null(),
        pszDisplayName: display.as_mut_ptr(),
        lpszTitle: title.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
        ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
        lpfn: None,
        lParam: 0,
        iImage: 0,
    };
    // SAFETY: 구조체는 호출 중 살아 있고 선택 결과는 CoTaskMemFree로 돌려준다.
    let pidl = unsafe { SHBrowseForFolderW(&browse) };
    if pidl.is_null() {
        return None;
    }
    let mut path_buffer = vec![0u16; 32768];
    // SAFETY: pidl은 대화 상자가 돌려준 것이고 버퍼는 경로를 담기에 충분하다.
    let ok = unsafe { SHGetPathFromIDListW(pidl, path_buffer.as_mut_ptr()) } != 0;
    unsafe {
        CoTaskMemFree(pidl);
    }
    if !ok {
        return None;
    }
    let end = path_buffer.iter().position(|&c| c == 0).unwrap_or(path_buffer.len());
    Some(PathBuf::from(String::from_utf16_lossy(&path_buffer[..end])))
}

#[cfg(not(windows))]
fn show_folder(_dialog: &FileDialog) -> Option<PathBuf> {
    None
}
