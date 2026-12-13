use crate::host::Status;
use std::{
    ffi::{c_void, OsStr},
    fs::File,
    io,
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::FreeLibrary,
    Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION},
    System::{
        LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
        Registry::{RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ},
    },
};

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

pub fn register(vendor: &str, name: &str, manifest: &Path) -> io::Result<()> {
    let key = wide(format!(r"Software\{vendor}\NativeMessagingHosts\{name}").as_ref());
    let data = wide(manifest.as_os_str());
    // NUL-terminated strings stay live for the duration of the call.
    let code = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            ptr::null(),
            REG_SZ,
            data.as_ptr().cast(),
            (data.len() * 2) as u32,
        )
    };
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    Ok(())
}

pub fn file_id(file: &File) -> io::Result<(u64, u64, u64)> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        info.dwVolumeSerialNumber as u64,
        ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
        info.nNumberOfLinks as u64,
    ))
}

pub fn amsi(data: &[u8], name: &OsStr) -> io::Result<Status> {
    type Init = unsafe extern "system" fn(*const u16, *mut *mut c_void) -> i32;
    type Scan = unsafe extern "system" fn(
        *mut c_void,
        *const c_void,
        u32,
        *const u16,
        *mut c_void,
        *mut u32,
    ) -> i32;
    type End = unsafe extern "system" fn(*mut c_void);
    // Resolve only the system DLL. ClamAV mode does not require AMSI.
    let lib = unsafe {
        LoadLibraryExW(
            wide("amsi.dll".as_ref()).as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if lib.is_null() {
        return Err(io::Error::last_os_error());
    }
    // The exported functions have the AMSI ABI. Keep the module loaded until
    // after Uninitialize, and never interpret API failures as clean results.
    let result = unsafe {
        (|| {
            let proc = |s: &std::ffi::CStr| {
                GetProcAddress(lib, s.as_ptr().cast()).ok_or_else(io::Error::last_os_error)
            };
            let init: Init = std::mem::transmute(proc(c"AmsiInitialize")?);
            let scan: Scan = std::mem::transmute(proc(c"AmsiScanBuffer")?);
            let end: End = std::mem::transmute(proc(c"AmsiUninitialize")?);
            let mut context = ptr::null_mut();
            if init(wide("Silkguard".as_ref()).as_ptr(), &mut context) != 0 || context.is_null() {
                return Ok(Status::Error);
            }
            let mut verdict = 0;
            let code = scan(
                context,
                data.as_ptr().cast(),
                data.len() as u32,
                wide(name).as_ptr(),
                ptr::null_mut(),
                &mut verdict,
            );
            end(context);
            Ok(match verdict {
                _ if code != 0 => Status::Error,
                0x4000..=0x4fff => Status::Error,
                0x8000.. => Status::Infected,
                _ => Status::Clean,
            })
        })()
    };
    unsafe {
        FreeLibrary(lib);
    }
    result
}
