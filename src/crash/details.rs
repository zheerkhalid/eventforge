//! Details of a driver file on this PC: where it is, its version, maker and
//! date, and whether it carries a valid digital signature. Read only; the
//! signature check never goes online.

use std::path::{Path, PathBuf};

/// The signature state of a driver file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Signature {
    #[default]
    Unknown,
    /// A valid signature inside the file.
    Signed,
    /// Listed in one of Windows' security catalogs (how Windows signs most
    /// of its own drivers and many device drivers).
    Catalog,
    /// A signature is there but Windows does not trust it.
    Untrusted,
    NotSigned,
}

impl Signature {
    pub fn label(self) -> &'static str {
        match self {
            Signature::Signed => "Signed",
            Signature::Catalog => "Signed (Windows catalog)",
            Signature::Untrusted => "Signature not trusted",
            Signature::NotSigned => "Not signed",
            Signature::Unknown => "Not checked",
        }
    }

    pub fn is_ok(self) -> bool {
        matches!(self, Signature::Signed | Signature::Catalog)
    }
}

/// What EventForge found out about one driver.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DriverDetails {
    /// File name as listed in the dump.
    pub name: String,
    /// Where the file is on this PC, when found.
    pub path: Option<String>,
    pub description: String,
    pub company: String,
    pub product: String,
    pub version: String,
    /// The file's last-modified time (UTC seconds).
    pub file_date: Option<i64>,
    pub signature: Signature,
    /// The build date written into the driver (from the dump), when it
    /// looks like a real date.
    pub link_date: Option<i64>,
}

impl DriverDetails {
    pub fn microsoft(&self) -> bool {
        self.company.to_ascii_lowercase().contains("microsoft")
    }

    /// "the NVIDIA graphics driver" / the description / the product.
    pub fn what(&self) -> String {
        if let Some(k) = crate::kb::drivers::known(&self.name) {
            return k.what.to_string();
        }
        if !self.description.is_empty() {
            let mut s = self.description.clone();
            if !self.company.is_empty() && !s.contains(&self.company) {
                s.push_str(&format!(" from {}", self.company));
            }
            return s;
        }
        crate::kb::drivers::role(&self.name)
    }

    /// The driver's age in whole years at `now`, from the best date known.
    pub fn age_years(&self, now: i64) -> Option<i64> {
        let t = self.link_date.or(self.file_date)?;
        (now > t).then(|| (now - t) / (365 * 86_400))
    }
}

/// A link time stamp that is a believable date (2000 to now + 1 day).
/// Windows' own files carry a hash there instead, so callers skip those.
pub fn plausible_link_date(ts: u32, now: i64) -> Option<i64> {
    let t = ts as i64;
    (946_684_800..=now + 86_400).contains(&t).then_some(t)
}

/// Looks up each driver on this PC.
pub fn lookup(names: &[String]) -> Vec<DriverDetails> {
    let services = service_paths();
    names
        .iter()
        .map(|name| {
            let path = find_file(name, &services);
            let mut d = DriverDetails {
                name: name.clone(),
                ..Default::default()
            };
            if let Some(p) = path {
                fill_from_file(&mut d, &p);
                d.path = Some(p.to_string_lossy().into_owned());
            }
            d
        })
        .collect()
}

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// Turns a service's ImagePath into a file path.
pub fn normalize_image_path(raw: &str, root: &Path) -> Option<PathBuf> {
    let mut s = raw.trim().trim_matches('"').to_string();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix(r"\??\") {
        s = rest.to_string();
    }
    let lower = s.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        return Some(root.join(&s[s.len() - rest.len()..]));
    }
    if let Some(rest) = lower.strip_prefix(r"%systemroot%\") {
        return Some(root.join(&s[s.len() - rest.len()..]));
    }
    if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        return Some(root.join(&s));
    }
    if s.len() > 2 && s.as_bytes()[1] == b':' {
        return Some(PathBuf::from(s));
    }
    None
}

/// Lower-case file name -> path, from the drivers Windows knows as
/// services.
fn service_paths() -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        let root = system_root();
        let Ok(services) =
            RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\CurrentControlSet\Services")
        else {
            return out;
        };
        for name in services.enum_keys().flatten() {
            let Ok(key) = services.open_subkey(&name) else {
                continue;
            };
            let Ok(image) = key.get_value::<String, _>("ImagePath") else {
                continue;
            };
            if !image.to_ascii_lowercase().ends_with(".sys") {
                continue;
            }
            if let Some(p) = normalize_image_path(&image, &root) {
                if let Some(file) = p.file_name() {
                    out.push((file.to_string_lossy().to_ascii_lowercase(), p));
                }
            }
        }
    }
    out
}

fn find_file(name: &str, services: &[(String, PathBuf)]) -> Option<PathBuf> {
    if name.contains(['\\', '/', ':']) || name.is_empty() {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let root = system_root();
    services
        .iter()
        .filter(|(n, _)| *n == lower)
        .map(|(_, p)| p.clone())
        .chain([
            root.join("System32").join("drivers").join(name),
            root.join("System32").join(name),
        ])
        .find(|p| p.is_file())
}

fn fill_from_file(d: &mut DriverDetails, path: &Path) {
    d.file_date = std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|t| t.as_secs() as i64);
    #[cfg(windows)]
    {
        if let Some(v) = version_info(path) {
            d.description = v.0;
            d.company = v.1;
            d.product = v.2;
            d.version = v.3;
        }
        d.signature = signature(path);
    }
}

/// (description, company, product, version) from the file's version
/// resource.
#[cfg(windows)]
fn version_info(path: &Path) -> Option<(String, String, String, String)> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    let wpath = crate::sys::wide(&path.to_string_lossy());
    // SAFETY: the buffer is sized as Windows asks and outlives every query
    // into it; returned pointers are only read within its bounds.
    unsafe {
        let size = GetFileVersionInfoSizeW(PCWSTR(wpath.as_ptr()), None);
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        GetFileVersionInfoW(PCWSTR(wpath.as_ptr()), 0, size, buf.as_mut_ptr().cast()).ok()?;
        let mut langs: Vec<(u16, u16)> = Vec::new();
        let mut ptr = std::ptr::null_mut();
        let mut len = 0u32;
        let key = crate::sys::wide(r"\VarFileInfo\Translation");
        if VerQueryValueW(
            buf.as_ptr().cast(),
            PCWSTR(key.as_ptr()),
            &mut ptr,
            &mut len,
        )
        .as_bool()
            && !ptr.is_null()
        {
            let pairs = (len as usize / 4).min(8);
            let words = std::slice::from_raw_parts(ptr as *const u16, pairs * 2);
            for p in words.as_chunks::<2>().0 {
                langs.push((p[0], p[1]));
            }
        }
        langs.extend([(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)]);
        let query = |field: &str| -> String {
            for (lang, cp) in &langs {
                let key = crate::sys::wide(&format!(r"\StringFileInfo\{lang:04x}{cp:04x}\{field}"));
                let mut ptr = std::ptr::null_mut();
                let mut len = 0u32;
                if VerQueryValueW(
                    buf.as_ptr().cast(),
                    PCWSTR(key.as_ptr()),
                    &mut ptr,
                    &mut len,
                )
                .as_bool()
                    && !ptr.is_null()
                    && len > 0
                {
                    let s = std::slice::from_raw_parts(ptr as *const u16, len as usize);
                    let text = crate::sys::from_wide(s);
                    let text = text.trim().to_string();
                    if !text.is_empty() {
                        return text;
                    }
                }
            }
            String::new()
        };
        let mut version = query("FileVersion");
        // "10.0.26100.1 (WinBuild.160101.0800)" -> "10.0.26100.1"
        if let Some(i) = version.find(" (") {
            version.truncate(i);
        }
        Some((
            query("FileDescription"),
            query("CompanyName"),
            query("ProductName"),
            version,
        ))
    }
}

/// Checks the file's signature (embedded first, then Windows' catalogs).
/// Never downloads anything: revocation is not checked online.
#[cfg(windows)]
fn signature(path: &Path) -> Signature {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HANDLE, HWND, TRUST_E_NOSIGNATURE};
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
        WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    let wpath = crate::sys::wide(&path.to_string_lossy());
    // SAFETY: every structure is local and outlives both calls; the state
    // handle opened by VERIFY is closed by CLOSE.
    let status = unsafe {
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wpath.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
        status
    };
    if status == 0 {
        return Signature::Signed;
    }
    if in_catalog(path) {
        return Signature::Catalog;
    }
    if status == TRUST_E_NOSIGNATURE.0 {
        Signature::NotSigned
    } else {
        Signature::Untrusted
    }
}

/// Whether the file's hash is listed in one of Windows' security catalogs.
#[cfg(windows)]
fn in_catalog(path: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows::core::w;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext,
    };
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let handle = HANDLE(file.as_raw_handle());
    for algorithm in [w!("SHA256"), w!("SHA1")] {
        // SAFETY: the admin context and catalog context are released before
        // leaving; the hash buffer is sized as Windows reports.
        let found = unsafe {
            let mut admin: isize = 0;
            if CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, 0).is_err() {
                continue;
            }
            let mut len = 0u32;
            let _ = CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, None, 0);
            let mut found = false;
            if (1..=64).contains(&len) {
                let mut hash = vec![0u8; len as usize];
                if CryptCATAdminCalcHashFromFileHandle2(
                    admin,
                    handle,
                    &mut len,
                    Some(hash.as_mut_ptr()),
                    0,
                )
                .is_ok()
                {
                    let info =
                        CryptCATAdminEnumCatalogFromHash(admin, &hash[..len as usize], 0, None);
                    if info != 0 {
                        found = true;
                        let _ = CryptCATAdminReleaseCatalogContext(admin, info, 0);
                    }
                }
            }
            let _ = CryptCATAdminReleaseContext(admin, 0);
            found
        };
        if found {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_paths() {
        let root = Path::new(r"C:\Windows");
        assert_eq!(
            normalize_image_path(r"\SystemRoot\System32\drivers\fake.sys", root),
            Some(PathBuf::from(r"C:\Windows\System32\drivers\fake.sys"))
        );
        assert_eq!(
            normalize_image_path(r"System32\DriverStore\FileRepository\x\fake.sys", root),
            Some(PathBuf::from(
                r"C:\Windows\System32\DriverStore\FileRepository\x\fake.sys"
            ))
        );
        assert_eq!(
            normalize_image_path(r"\??\D:\Tools\fake.sys", root),
            Some(PathBuf::from(r"D:\Tools\fake.sys"))
        );
        assert_eq!(
            normalize_image_path(r#""%SystemRoot%\system32\fake.sys""#, root),
            Some(PathBuf::from(r"C:\Windows\system32\fake.sys"))
        );
        assert_eq!(normalize_image_path("fake.sys", root), None);
        assert_eq!(normalize_image_path("", root), None);
    }

    #[test]
    fn dates_and_descriptions() {
        let now = 1_800_000_000;
        assert_eq!(plausible_link_date(0x6500_0000, now), Some(0x6500_0000));
        assert_eq!(plausible_link_date(0x1234, now), None);
        assert_eq!(plausible_link_date(0xF000_0000, now), None);
        let d = DriverDetails {
            name: "fakegpu.sys".into(),
            description: "Fake Graphics Driver".into(),
            company: "Example Devices".into(),
            link_date: Some(now - 6 * 365 * 86_400 - 10),
            ..Default::default()
        };
        assert_eq!(d.what(), "Fake Graphics Driver from Example Devices");
        assert_eq!(d.age_years(now), Some(6));
        assert!(!d.microsoft());
        let k = DriverDetails {
            name: "nvlddmkm.sys".into(),
            ..Default::default()
        };
        assert!(k.what().contains("NVIDIA"));
    }

    #[test]
    fn names_with_paths_are_not_looked_up() {
        assert_eq!(find_file(r"..\..\x.sys", &[]), None);
        assert_eq!(find_file("", &[]), None);
    }
}

#[cfg(test)]
mod live {
    /// Reads real driver files on this PC (read only). Run with
    /// `cargo test live_driver_lookup -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn live_driver_lookup() {
        let names: Vec<String> = [
            "ntfs.sys",
            "tcpip.sys",
            "nvlddmkm.sys",
            "igdkmdn64.sys",
            "rt640x64.sys",
            "netwtw14.sys",
            "iastorvd.sys",
            "no-such-driver.sys",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for d in super::lookup(&names) {
            println!(
                "{:<20} found={} company={:?} version={:?} signature={:?} microsoft={}",
                d.name,
                d.path.is_some(),
                d.company,
                d.version,
                d.signature,
                d.microsoft()
            );
        }
    }
}
