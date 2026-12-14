//! HKCU 레지스트리 경로와 최소 RegKey 래퍼.
//!
//! 모든 키는 HKEY_CURRENT_USER 아래에만 쓴다. 관리자 권한이 필요 없고,
//! 제거할 때도 우리가 만든 키만 지우면 된다.
//!
//! 환경 변수 `MYZIP_REG_ROOT` 를 주면 모든 경로를 그 아래로 옮긴다.
//! 테스트가 사용자의 실제 탐색기 설정을 건드리지 않게 하기 위한 장치다.

pub const ENV_ROOT: &str = "MYZIP_REG_ROOT";

/// 샌드박스 중이면 그 루트.
pub fn sandbox() -> Option<String> {
    std::env::var(ENV_ROOT)
        .ok()
        .filter(|r| !r.trim().is_empty())
}

/// HKCU 기준 경로를 (샌드박스를 반영해) 돌려준다.
pub fn path(relative: &str) -> String {
    match sandbox() {
        Some(root) => format!("{}\\{relative}", root.trim_end_matches('\\')),
        None => relative.to_owned(),
    }
}

pub type HKEY = *mut std::ffi::c_void;

pub const HKEY_CURRENT_USER: HKEY = 0x8000_0001usize as HKEY;
pub const HKEY_LOCAL_MACHINE: HKEY = 0x8000_0002usize as HKEY;
pub const KEY_READ: u32 = 0x0002_0019;
pub const KEY_WRITE: u32 = 0x0002_0006;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_DWORD: u32 = 4;

/// 미리 정의된 루트 키 핸들 래퍼. 닫지 않는다.
pub struct RegKey {
    handle: HKEY,
    owned: bool,
}

pub fn hkcu() -> RegKey {
    RegKey::predef(HKEY_CURRENT_USER)
}

pub fn hklm() -> RegKey {
    RegKey::predef(HKEY_LOCAL_MACHINE)
}

#[cfg(windows)]
mod ffi {
    use super::HKEY;
    use std::ffi::c_void;

    #[link(name = "advapi32")]
    unsafe extern "system" {
        pub fn RegOpenKeyExW(
            hKey: HKEY,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut HKEY,
        ) -> i32;
        pub fn RegCreateKeyExW(
            hKey: HKEY,
            lpSubKey: *const u16,
            Reserved: usize,
            lpClass: *const u16,
            dwOptions: u32,
            samDesired: u32,
            lpSecurityAttributes: *const c_void,
            phkResult: *mut HKEY,
            lpdwDisposition: *mut u32,
        ) -> i32;
        pub fn RegQueryValueExW(
            hKey: HKEY,
            lpValueName: *const u16,
            lpReserved: *mut c_void,
            lpType: *mut u32,
            lpData: *mut u8,
            lpcbData: *mut u32,
        ) -> i32;
        pub fn RegSetValueExW(
            hKey: HKEY,
            lpValueName: *const u16,
            Reserved: u32,
            dwType: u32,
            lpData: *const u8,
            cbData: u32,
        ) -> i32;
        pub fn RegDeleteValueW(hKey: HKEY, lpValueName: *const u16) -> i32;
        pub fn RegDeleteTreeW(hKey: HKEY, lpSubKey: *const u16) -> i32;
        pub fn RegCloseKey(hKey: HKEY) -> i32;
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(rc: i32) -> std::io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(rc))
    }
}

impl RegKey {
    pub fn predef(handle: HKEY) -> Self {
        Self {
            handle,
            owned: false,
        }
    }

    pub fn open_subkey(&self, path: &str, access: u32) -> std::io::Result<RegKey> {
        #[cfg(windows)]
        {
            let wide_path = wide(path);
            let mut handle: HKEY = std::ptr::null_mut();
            // SAFETY: 문자열은 null로 끝나고 호출 중 살아 있다.
            check(unsafe {
                ffi::RegOpenKeyExW(
                    self.handle,
                    wide_path.as_ptr(),
                    0,
                    access,
                    &mut handle,
                )
            })?;
            Ok(Self {
                handle,
                owned: true,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (path, access);
            Err(std::io::Error::from_raw_os_error(2))
        }
    }

    pub fn create_subkey(&self, path: &str) -> std::io::Result<RegKey> {
        #[cfg(windows)]
        {
            let wide_path = wide(path);
            let mut handle: HKEY = std::ptr::null_mut();
            // SAFETY: 문자열은 null로 끝나고 호출 중 살아 있다.
            check(unsafe {
                ffi::RegCreateKeyExW(
                    self.handle,
                    wide_path.as_ptr(),
                    0,
                    std::ptr::null(),
                    0,
                    KEY_WRITE,
                    std::ptr::null(),
                    &mut handle,
                    std::ptr::null_mut(),
                )
            })?;
            Ok(Self {
                handle,
                owned: true,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            Err(std::io::Error::from_raw_os_error(2))
        }
    }

    pub fn set_value(&self, name: &str, value: &str) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            let wide_name = wide(name);
            let lp_name = if name.is_empty() {
                std::ptr::null()
            } else {
                wide_name.as_ptr()
            };
            let wide_value = wide(value);
            let bytes: &[u8] = unsafe {
                std::slice::from_raw_parts(wide_value.as_ptr().cast::<u8>(), wide_value.len() * 2)
            };
            // SAFETY: 버퍼는 호출 중 살아 있고 길이는 바이트 단위다.
            check(unsafe {
                ffi::RegSetValueExW(
                    self.handle,
                    lp_name,
                    0,
                    REG_SZ,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                )
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (name, value);
            Err(std::io::Error::from_raw_os_error(2))
        }
    }

    pub fn get_string(&self, name: &str) -> std::io::Result<String> {
        let (vtype, bytes) = self.get_raw(name)?;
        if vtype != REG_SZ && vtype != REG_EXPAND_SZ {
            return Err(std::io::Error::from_raw_os_error(13));
        }
        let mut wide: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        if wide.last() == Some(&0) {
            wide.pop();
        }
        Ok(String::from_utf16_lossy(&wide))
    }

    pub fn get_raw(&self, name: &str) -> std::io::Result<(u32, Vec<u8>)> {
        #[cfg(windows)]
        {
            let wide_name = wide(name);
            let lp_name = if name.is_empty() {
                std::ptr::null()
            } else {
                wide_name.as_ptr()
            };
            let mut vtype: u32 = 0;
            let mut size: u32 = 0;
            // SAFETY: lpData가 null이면 필요한 크기만 받는다.
            check(unsafe {
                ffi::RegQueryValueExW(
                    self.handle,
                    lp_name,
                    std::ptr::null_mut(),
                    &mut vtype,
                    std::ptr::null_mut(),
                    &mut size,
                )
            })?;
            let mut buf = vec![0u8; size as usize];
            // SAFETY: 버퍼는 size 바이트를 담을 수 있다.
            check(unsafe {
                ffi::RegQueryValueExW(
                    self.handle,
                    lp_name,
                    std::ptr::null_mut(),
                    &mut vtype,
                    buf.as_mut_ptr(),
                    &mut size,
                )
            })?;
            buf.truncate(size as usize);
            Ok((vtype, buf))
        }
        #[cfg(not(windows))]
        {
            let _ = name;
            Err(std::io::Error::from_raw_os_error(2))
        }
    }

    pub fn delete_value(&self, name: &str) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            let wide_name = wide(name);
            let lp_name = if name.is_empty() {
                std::ptr::null()
            } else {
                wide_name.as_ptr()
            };
            // SAFETY: 이름은 null로 끝나고 호출 중 살아 있다.
            check(unsafe { ffi::RegDeleteValueW(self.handle, lp_name) })
        }
        #[cfg(not(windows))]
        {
            let _ = name;
            Err(std::io::Error::from_raw_os_error(2))
        }
    }

    pub fn delete_subkey_all(&self, path: &str) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            let wide_path = wide(path);
            // SAFETY: 문자열은 null로 끝나고 호출 중 살아 있다.
            check(unsafe { ffi::RegDeleteTreeW(self.handle, wide_path.as_ptr()) })
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            Err(std::io::Error::from_raw_os_error(2))
        }
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.owned && !self.handle.is_null() {
            // SAFETY: 소유한 핸들을 한 번만 닫는다.
            unsafe {
                ffi::RegCloseKey(self.handle);
            }
        }
        #[cfg(not(windows))]
        let _ = self.owned;
    }
}
