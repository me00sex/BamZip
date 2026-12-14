//! 자체 Win32 FFI 선언.
//!
//! windows-sys 크레이트를 쓰지 않기 위한 최소 선언 모음이다.
//! 시그니처는 Win32 API 문서의 호출 규칙(stdcall, x64에서는 단일 규약)을 따른다.

#![cfg(windows)]

use std::ffi::c_void;

pub type HANDLE = *mut c_void;

pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

// 표준 핸들 종류 (GetStdHandle)
pub const STD_INPUT_HANDLE: u32 = 0xffff_fff6;
pub const STD_OUTPUT_HANDLE: u32 = 0xffff_fff5;
pub const STD_ERROR_HANDLE: u32 = 0xffff_fff4;
pub const ATTACH_PARENT_PROCESS: u32 = 0xffff_ffff;

// 명명 파이프
pub const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
pub const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
pub const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
pub const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
pub const PIPE_WAIT: u32 = 0x0000_0000;
pub const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
pub const ERROR_PIPE_BUSY: u32 = 231;
pub const ERROR_PIPE_CONNECTED: u32 = 535;

// 메시지 상자
pub const MB_OK: u32 = 0x0000_0000;
pub const MB_ICONERROR: u32 = 0x0000_0010;
pub const MB_ICONWARNING: u32 = 0x0000_0030;
pub const MB_ICONINFORMATION: u32 = 0x0000_0040;
pub const MB_SETFOREGROUND: u32 = 0x0001_0000;
pub const MB_TOPMOST: u32 = 0x0004_0000;

pub const SW_SHOWNORMAL: i32 = 1;

// 탐색기 변경 알림
pub const SHCNE_ASSOCCHANGED: u32 = 0x0800_0000;
pub const SHCNF_IDLIST: u32 = 0x0000;
pub const SHCNF_FLUSHNOWAIT: u32 = 0x1000;

// 파일 대화 상자 (OPENFILENAMEW Flags)
pub const OFN_EXPLORER: u32 = 0x0008_0000;
pub const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
pub const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
pub const OFN_HIDEREADONLY: u32 = 0x0000_0004;
pub const OFN_ALLOWMULTISELECT: u32 = 0x0000_0200;
pub const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
pub const OFN_ENABLESIZING: u32 = 0x0080_0000;

// 폴더 선택 (BROWSEINFOW ulFlags)
pub const BIF_RETURNONLYFSDIRS: u32 = 0x0001;
pub const BIF_NEWDIALOGSTYLE: u32 = 0x0040;

pub const COINIT_APARTMENTTHREADED: u32 = 0x2;

/// GetOpenFileNameW / GetSaveFileNameW 의 OPENFILENAMEW 구조체 (Win64 레이아웃).
#[repr(C)]
pub struct OPENFILENAMEW {
    pub lStructSize: u32,
    pub hwndOwner: *mut c_void,
    pub hInstance: *mut c_void,
    pub lpstrFilter: *const u16,
    pub lpstrCustomFilter: *mut u16,
    pub nMaxCustFilter: u32,
    pub nFilterIndex: u32,
    pub lpstrFile: *mut u16,
    pub nMaxFile: u32,
    pub lpstrFileTitle: *mut u16,
    pub nMaxFileTitle: u32,
    pub lpstrInitialDir: *const u16,
    pub lpstrTitle: *const u16,
    pub Flags: u32,
    pub nFileOffset: u16,
    pub nFileExtension: u16,
    pub lpstrDefExt: *const u16,
    pub lCustData: isize,
    pub lpfnHook: Option<unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize>,
    pub lpTemplateName: *const u16,
    pub pvReserved: *mut c_void,
    pub dwReserved: u32,
    pub FlagsEx: u32,
}

/// SHBrowseForFolderW 의 BROWSEINFOW 구조체.
#[repr(C)]
pub struct BROWSEINFOW {
    pub hwndOwner: *mut c_void,
    pub pidlRoot: *const c_void,
    pub pszDisplayName: *mut u16,
    pub lpszTitle: *const u16,
    pub ulFlags: u32,
    pub lpfn: Option<unsafe extern "system" fn(*mut c_void, u32, isize) -> i32>,
    pub lParam: isize,
    pub iImage: i32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    pub fn GetStdHandle(nStdHandle: u32) -> HANDLE;
    pub fn AttachConsole(dwProcessId: u32) -> i32;
    pub fn CloseHandle(hObject: HANDLE) -> i32;
    pub fn GetLastError() -> u32;
    pub fn FlushFileBuffers(hFile: HANDLE) -> i32;
    pub fn CreateNamedPipeW(
        lpName: *const u16,
        dwOpenMode: u32,
        dwPipeMode: u32,
        nMaxInstances: u32,
        nOutBufferSize: u32,
        nInBufferSize: u32,
        nDefaultTimeOut: u32,
        lpSecurityAttributes: *const c_void,
    ) -> HANDLE;
    pub fn ConnectNamedPipe(hNamedPipe: HANDLE, lpOverlapped: *mut c_void) -> i32;
    pub fn DisconnectNamedPipe(hNamedPipe: HANDLE) -> i32;
    pub fn WaitNamedPipeW(lpNamedPipeName: *const u16, nTimeOut: u32) -> i32;
}

#[link(name = "user32")]
unsafe extern "system" {
    pub fn MessageBoxW(hWnd: *mut c_void, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
    pub fn ShellExecuteW(
        hwnd: *mut c_void,
        lpOperation: *const u16,
        lpFile: *const u16,
        lpParameters: *const u16,
        lpDirectory: *const u16,
        nShowCmd: i32,
    ) -> *mut c_void;
    pub fn SHChangeNotify(wEventId: u32, uFlags: u32, dwItem1: *const c_void, dwItem2: *const c_void);
    pub fn SHBrowseForFolderW(lpbi: *const BROWSEINFOW) -> *mut c_void;
    pub fn SHGetPathFromIDListW(pidl: *const c_void, pszPath: *mut u16) -> i32;
}

#[link(name = "comdlg32")]
unsafe extern "system" {
    pub fn GetOpenFileNameW(lpofn: *mut OPENFILENAMEW) -> i32;
    pub fn GetSaveFileNameW(lpofn: *mut OPENFILENAMEW) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    pub fn CoTaskMemFree(pv: *const c_void);
    pub fn CoInitializeEx(pvReserved: *const c_void, dwCoInit: u32) -> i32;
}
