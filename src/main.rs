#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("WinBridge currently requires Linux x86_64");

mod abi_trampoline;
mod pe_loader;
mod sud_handler;

use abi_trampoline::{GuestStack, GuestThunks};
use pe_loader::{PeImage, UnsupportedImport, UnsupportedMachine};
use std::{
    env,
    error::Error,
    path::{Path, PathBuf},
    process::Command,
};

fn run() -> Result<(), Box<dyn Error>> {
    let path = env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: winbridge <program.exe>")?;
    reject_non_windows_installers(&path)?;
    warn_known_compatibility(&path);
    let allow_wine_fallback = env::var_os("SUD_ONLY").is_none();

    let mut image = match PeImage::load(&path) {
        Ok(image) => image,
        Err(error) if error.downcast_ref::<UnsupportedMachine>().is_some() => {
            let machine = error.downcast_ref::<UnsupportedMachine>().unwrap().0;
            return launch_with_wine(
                &path,
                &format!("PE architecture {machine:#06x} is not supported by SUD"),
                allow_wine_fallback,
            );
        }
        Err(error) if error.downcast_ref::<UnsupportedImport>().is_some() => {
            let reason = error.to_string();
            return launch_with_wine(
                &path,
                &format!("unsupported Windows API or import: {reason}"),
                allow_wine_fallback,
            );
        }
        Err(error) => return Err(error),
    };
    let thunks = match GuestThunks::new() {
        Ok(thunks) => thunks,
        Err(error) => {
            drop(image);
            return launch_with_wine(
                &path,
                &format!("could not prepare SUD stubs: {error}"),
                allow_wine_fallback,
            );
        }
    };
    if let Err(error) = image.resolve_imports(&thunks) {
        drop(thunks);
        drop(image);
        return launch_with_wine(
            &path,
            &format!("unsupported Windows API or import: {error}"),
            allow_wine_fallback,
        );
    }
    if let Err(error) = image.protect_sections() {
        drop(thunks);
        drop(image);
        return launch_with_wine(
            &path,
            &format!("unsupported PE sections: {error}"),
            allow_wine_fallback,
        );
    }

    let stack = match GuestStack::new(1024 * 1024) {
        Ok(stack) => stack,
        Err(error) => {
            drop(thunks);
            drop(image);
            return launch_with_wine(
                &path,
                &format!("could not create the guest stack: {error}"),
                allow_wine_fallback,
            );
        }
    };
    let mut teb_peb = match TebPeb::new(image.base() as usize) {
        Ok(teb_peb) => teb_peb,
        Err(error) => {
            drop(stack);
            drop(thunks);
            drop(image);
            return launch_with_wine(
                &path,
                &format!("could not create the minimal TEB/PEB: {error}"),
                allow_wine_fallback,
            );
        }
    };
    if let Err(error) = teb_peb.install_gs() {
        drop(teb_peb);
        drop(stack);
        drop(thunks);
        drop(image);
        return launch_with_wine(
            &path,
            &format!("could not initialize GS for SUD: {error}"),
            allow_wine_fallback,
        );
    }

    // nix is used here for its typed process API; all low-level memory and
    // signal operations below need Linux-specific libc interfaces.
    eprintln!(
        "pid={} PE base={:#x} entry={:#x}",
        nix::unistd::getpid(),
        image.base() as usize,
        image.entry() as usize
    );

    if let Err(error) = sud_handler::install(image.range(), stack.range()) {
        drop(teb_peb);
        drop(stack);
        drop(thunks);
        drop(image);
        return launch_with_wine(
            &path,
            &format!("SUD is unavailable on this kernel or in this environment: {error}"),
            allow_wine_fallback,
        );
    }
    sud_handler::enter_guest();
    // SAFETY: the PE entry point is in an executable PE section, and the
    // trampoline switches to a dedicated writable guest stack while obeying
    // the Microsoft x64 call layout. The entry may terminate the process.
    unsafe { abi_trampoline::call_pe_entry(image.entry() as usize, stack.top()) };

    // Returning from the guest is an ABI boundary: enable native syscalls
    // before invoking prctl or Rust's runtime again.
    sud_handler::leave_guest();
    sud_handler::disable()?;
    teb_peb.clear_gs()?;
    Ok(())
}

fn reject_non_windows_installers(path: &Path) -> Result<(), Box<dyn Error>> {
    let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
        return Ok(());
    };
    if extension.eq_ignore_ascii_case("dmg") {
        return Err(
            "WinBridge cannot install a macOS .dmg image on Linux. Use a Linux package such as .deb, .rpm, AppImage, or Flatpak instead."
                .into(),
        );
    }
    if extension.eq_ignore_ascii_case("pkg") || extension.eq_ignore_ascii_case("app") {
        return Err(
            "This is a macOS installer or app bundle. WinBridge handles Windows PE .exe programs, not macOS applications."
                .into(),
        );
    }
    Ok(())
}

fn warn_known_compatibility(path: &Path) {
    let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
        return;
    };
    if [
        "robloxplayerbeta.exe",
        "robloxplayer.exe",
        "robloxplayerinstaller.exe",
    ]
    .iter()
    .any(|candidate| name.eq_ignore_ascii_case(candidate))
    {
        eprintln!(
            "WinBridge: Roblox's Hyperion compatibility layer is not supported by standard Wine. The SUD demonstration does not implement full Windows compatibility and cannot bypass anti-cheat checks."
        );
    }
}

fn launch_with_wine(path: &Path, reason: &str, allow_fallback: bool) -> Result<(), Box<dyn Error>> {
    if !allow_fallback {
        return Err(format!("SUD_ONLY=1 : {reason}").into());
    }
    eprintln!("SUD could not run this program ({reason}); trying Wine.");
    let status = Command::new("wine")
        .arg(path)
        .status()
        .map_err(|error| format!("{reason}; could not launch Wine: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("Wine exited with status {status}").into())
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("winbridge: {error}");
        std::process::exit(1);
    }
}

struct TebPeb {
    map: *mut libc::c_void,
    len: usize,
    teb: *mut u8,
    gs_installed: bool,
}

impl TebPeb {
    fn new(image_base: usize) -> Result<Self, Box<dyn Error>> {
        let page = page_size()?;
        let len = page.checked_mul(2).ok_or("TEB/PEB size overflow")?;
        // SAFETY: anonymous private mapping, checked against MAP_FAILED below.
        let map = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if map == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error().into());
        }
        let teb = map.cast::<u8>();
        let peb = unsafe { teb.add(page) };
        // SAFETY: both pages are writable. These are the x64 offsets used by
        // the minimal TEB/PEB subset: NT_TIB.Self, TEB.ProcessEnvironmentBlock,
        // and PEB.ImageBaseAddress. All other fields remain zero.
        unsafe {
            teb.add(0x30).cast::<usize>().write(teb as usize);
            teb.add(0x60).cast::<usize>().write(peb as usize);
            peb.add(0x10).cast::<usize>().write(image_base);
        }
        Ok(Self {
            map,
            len,
            teb,
            gs_installed: false,
        })
    }

    fn install_gs(&mut self) -> Result<(), Box<dyn Error>> {
        const ARCH_SET_GS: libc::c_int = 0x1001;
        // SAFETY: ARCH_SET_GS takes the current thread's user address; self.teb
        // points to the live mapping owned by this object.
        let result = unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_SET_GS, self.teb as usize) };
        if result == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        self.gs_installed = true;
        Ok(())
    }

    fn clear_gs(&mut self) -> Result<(), Box<dyn Error>> {
        const ARCH_SET_GS: libc::c_int = 0x1001;
        // SAFETY: clearing GS is supported by x86_64 arch_prctl and does not
        // alter glibc's FS-based thread-local storage.
        let result = unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_SET_GS, 0usize) };
        if result == -1 {
            return Err(std::io::Error::last_os_error().into());
        }
        self.gs_installed = false;
        Ok(())
    }
}

impl Drop for TebPeb {
    fn drop(&mut self) {
        if self.gs_installed {
            const ARCH_SET_GS: libc::c_int = 0x1001;
            // SAFETY: GS still points to this object's mapping; clear it before
            // unmapping so error cleanup cannot leave a dangling segment base.
            unsafe { libc::syscall(libc::SYS_arch_prctl, ARCH_SET_GS, 0usize) };
        }
        // SAFETY: map/len are the still-owned mmap returned in new().
        unsafe { libc::munmap(self.map, self.len) };
    }
}

fn page_size() -> Result<usize, Box<dyn Error>> {
    // SAFETY: sysconf has no pointer arguments.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size <= 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(size as usize)
}
