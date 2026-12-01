use crate::abi_trampoline::rt_sigreturn_address;
use std::{
    error::Error,
    io, ptr,
    sync::atomic::{AtomicUsize, Ordering},
};

const PR_SET_SYSCALL_USER_DISPATCH: libc::c_int = 59;
const PR_SYS_DISPATCH_ON: libc::c_int = 1;
const PR_SYS_DISPATCH_OFF: libc::c_int = 0;
const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;
const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;
const SYS_USER_DISPATCH_CODE: libc::c_int = 2;
const SA_RESTORER_LINUX: libc::c_int = 0x0400_0000;

const NTWRITEFILE_DEMO_ID: u64 = 0x1000;
const NTTERMINATEPROCESS_DEMO_ID: u64 = 0x1001;
const STATUS_SUCCESS: u64 = 0;
const STATUS_UNSUCCESSFUL: u64 = 0xc000_0001;
const STATUS_NOT_IMPLEMENTED: u64 = 0xc000_0002;
const STATUS_INVALID_HANDLE: u64 = 0xc000_0008;
const STATUS_INVALID_PARAMETER: u64 = 0xc000_000d;

static IMAGE_START: AtomicUsize = AtomicUsize::new(0);
static IMAGE_END: AtomicUsize = AtomicUsize::new(0);
static STACK_START: AtomicUsize = AtomicUsize::new(0);
static STACK_END: AtomicUsize = AtomicUsize::new(0);
static mut SELECTOR: u8 = SYSCALL_DISPATCH_FILTER_ALLOW;

unsafe extern "C" {
    static __executable_start: u8;
    static etext: u8;
}

#[repr(C)]
struct KernelSigaction {
    handler: usize,
    flags: libc::c_ulong,
    restorer: usize,
    // The x86_64 kernel ABI uses a 64-bit kernel_sigset_t here, not libc's
    // larger userspace sigset_t.
    mask: u64,
}

pub fn install(
    image_range: (usize, usize),
    stack_range: (usize, usize),
) -> Result<(), Box<dyn Error>> {
    IMAGE_START.store(image_range.0, Ordering::Relaxed);
    IMAGE_END.store(
        image_range
            .0
            .checked_add(image_range.1)
            .ok_or("PE image range overflow")?,
        Ordering::Relaxed,
    );
    STACK_START.store(stack_range.0, Ordering::Relaxed);
    STACK_END.store(
        stack_range
            .0
            .checked_add(stack_range.1)
            .ok_or("guest stack range overflow")?,
        Ordering::Relaxed,
    );

    install_alt_stack()?;
    install_sigsys_action()?;

    // The exclusive region is the native ELF executable's text. Syscalls
    // from that range (including our raw write and rt_sigreturn instructions)
    // are always allowed; all other sites follow SELECTOR.
    let start = ptr::addr_of!(__executable_start) as usize;
    let end = ptr::addr_of!(etext) as usize;
    if end <= start {
        return Err("invalid linker text boundaries for SUD".into());
    }
    let range_len = end - start;
    // SAFETY: this is the documented prctl interface. The selector is a
    // stable, writable one-byte static and the native range is linker-defined.
    let result = unsafe {
        libc::prctl(
            PR_SET_SYSCALL_USER_DISPATCH,
            PR_SYS_DISPATCH_ON,
            start as libc::c_ulong,
            range_len as libc::c_ulong,
            ptr::addr_of_mut!(SELECTOR),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error().into());
    }
    set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);
    Ok(())
}

pub fn enter_guest() {
    set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);
}

pub fn leave_guest() {
    set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);
}

pub fn disable() -> Result<(), Box<dyn Error>> {
    // SAFETY: PR_SYS_DISPATCH_OFF requires the remaining fields to be zero.
    let result = unsafe {
        libc::prctl(
            PR_SET_SYSCALL_USER_DISPATCH,
            PR_SYS_DISPATCH_OFF,
            0usize,
            0usize,
            0usize,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn set_selector(value: u8) {
    // SAFETY: SUD reads this byte asynchronously from the same thread. A
    // volatile store prevents the compiler from caching or removing the switch.
    unsafe { ptr::write_volatile(ptr::addr_of_mut!(SELECTOR), value) };
}

fn install_alt_stack() -> Result<(), Box<dyn Error>> {
    let len = 64 * 1024;
    // SAFETY: anonymous private writable mapping used exclusively for signal
    // delivery; it remains mapped for the lifetime of the process.
    let memory = unsafe {
        libc::mmap(
            ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if memory == libc::MAP_FAILED {
        return Err(io::Error::last_os_error().into());
    }
    let stack = libc::stack_t {
        ss_sp: memory,
        ss_flags: 0,
        ss_size: len,
    };
    // SAFETY: stack points to the live mmap above and has a conventional size.
    if unsafe { libc::sigaltstack(&stack, ptr::null_mut()) } != 0 {
        unsafe { libc::munmap(memory, len) };
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn install_sigsys_action() -> Result<(), Box<dyn Error>> {
    let action = KernelSigaction {
        handler: signal_handler as *const () as usize,
        flags: (libc::SA_SIGINFO | libc::SA_ONSTACK | SA_RESTORER_LINUX) as libc::c_ulong,
        restorer: rt_sigreturn_address() as usize,
        mask: 0,
    };
    // Use the kernel ABI directly: glibc's sigaction wrapper substitutes its
    // own restorer, whose rt_sigreturn syscall lives outside the native text
    // range and would recursively trigger SUD. x86_64 rt_sigaction uses an
    // 8-byte kernel signal mask.
    // SAFETY: action matches the Linux x86_64 kernel layout, handler has the
    // SA_SIGINFO ABI, and restorer points at our native assembly trampoline.
    let result = unsafe {
        libc::syscall(
            libc::SYS_rt_sigaction,
            libc::SIGSYS,
            &action as *const KernelSigaction,
            ptr::null_mut::<KernelSigaction>(),
            std::mem::size_of::<u64>(),
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

extern "C" fn signal_handler(
    signal: libc::c_int,
    info: *mut libc::siginfo_t,
    context: *mut libc::c_void,
) {
    if signal != libc::SIGSYS || context.is_null() {
        return;
    }
    // SUD signals are synchronous. The signal frame owns a writable ucontext_t;
    // modifying REG_RAX controls the value observed after sigreturn.
    let ucontext = context.cast::<libc::ucontext_t>();
    unsafe {
        let regs = &mut (*ucontext).uc_mcontext.gregs;
        let syscall_id = regs[libc::REG_RAX as usize] as u64;
        if !info.is_null() && (*info).si_code != SYS_USER_DISPATCH_CODE {
            regs[libc::REG_RAX as usize] = STATUS_NOT_IMPLEMENTED as libc::greg_t;
            return;
        }

        // The handler switches to ALLOW while doing the emulation work and
        // restores BLOCK before returning to guest code. The native range also
        // protects its raw syscall instruction from recursive dispatch.
        set_selector(SYSCALL_DISPATCH_FILTER_ALLOW);
        let result = match syscall_id {
            NTWRITEFILE_DEMO_ID => emulate_nt_write_file(regs),
            NTTERMINATEPROCESS_DEMO_ID => emulate_nt_terminate_process(regs),
            _ => STATUS_NOT_IMPLEMENTED,
        };
        set_selector(SYSCALL_DISPATCH_FILTER_BLOCK);
        regs[libc::REG_RAX as usize] = result as libc::greg_t;
    }
}

unsafe fn emulate_nt_write_file(regs: &mut [libc::greg_t; 23]) -> u64 {
    let handle = regs[libc::REG_R10 as usize] as u64;
    let event = regs[libc::REG_RDX as usize] as u64;
    let apc_routine = regs[libc::REG_R8 as usize] as u64;
    let apc_context = regs[libc::REG_R9 as usize] as u64;
    if event != 0 || apc_routine != 0 || apc_context != 0 {
        return STATUS_NOT_IMPLEMENTED;
    }
    let fd = match handle {
        1 | 0xffff_ffff_ffff_fff5 => 1, // stdout / STD_OUTPUT_HANDLE (-11)
        2 | 0xffff_ffff_ffff_fff4 => 2, // stderr / STD_ERROR_HANDLE (-12)
        _ => return STATUS_INVALID_HANDLE,
    };
    let rsp = regs[libc::REG_RSP as usize] as usize;
    if !guest_range(rsp, 0x50, false) {
        return STATUS_INVALID_PARAMETER;
    }
    let iosb = ptr::read_unaligned((rsp + 0x28) as *const u64) as usize;
    let buffer = ptr::read_unaligned((rsp + 0x30) as *const u64) as usize;
    let length = ptr::read_unaligned((rsp + 0x38) as *const u64) as usize;
    if length > 1024 * 1024
        || (length != 0 && !guest_range(buffer, length, false))
        || (iosb != 0 && !guest_range(iosb, 16, true))
    {
        return STATUS_INVALID_PARAMETER;
    }
    let written = linux_write(fd, buffer as *const u8, length);
    if written < 0 {
        return STATUS_UNSUCCESSFUL;
    }
    if iosb != 0 && guest_range(iosb, 16, true) {
        // IO_STATUS_BLOCK is { NTSTATUS Status; ULONG_PTR Information; } on x64.
        ptr::write_unaligned(iosb as *mut u64, STATUS_SUCCESS);
        ptr::write_unaligned((iosb + 8) as *mut u64, written as u64);
    }
    STATUS_SUCCESS
}

unsafe fn emulate_nt_terminate_process(regs: &mut [libc::greg_t; 23]) -> u64 {
    let handle = regs[libc::REG_R10 as usize] as u64;
    if handle != 0xffff_ffff_ffff_ffff {
        return STATUS_INVALID_HANDLE;
    }
    let status = regs[libc::REG_RDX as usize] as u32 as usize;
    // SAFETY: exit_group does not return and is issued from native ELF text,
    // which is inside SUD's always-allowed exclusion interval.
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") libc::SYS_exit_group as usize,
            in("rdi") status,
            options(noreturn, nostack)
        )
    }
}

unsafe fn linux_write(fd: i32, buffer: *const u8, length: usize) -> isize {
    let result: usize;
    // SAFETY: direct Linux write(2) ABI. Its syscall instruction is in this
    // executable's linker-defined native text range and is therefore exempt.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") libc::SYS_write as usize => result,
            in("rdi") fd as usize,
            in("rsi") buffer as usize,
            in("rdx") length,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        )
    }
    result as isize
}

fn guest_range(address: usize, length: usize, writable: bool) -> bool {
    if length == 0 {
        return true;
    }
    let Some(end) = address.checked_add(length) else {
        return false;
    };
    let image_start = IMAGE_START.load(Ordering::Relaxed);
    let image_end = IMAGE_END.load(Ordering::Relaxed);
    let stack_start = STACK_START.load(Ordering::Relaxed);
    let stack_end = STACK_END.load(Ordering::Relaxed);
    // PE sections can be read-only; IOSB writes are accepted only on the
    // dedicated RW guest stack. Buffer reads may use either guest mapping.
    let in_image = address >= image_start && end <= image_end;
    let in_stack = address >= stack_start && end <= stack_end;
    if writable {
        in_stack
    } else {
        in_image || in_stack
    }
}
