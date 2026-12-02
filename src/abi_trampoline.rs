use std::{error::Error, io, ptr};

const NTWRITEFILE_DEMO_ID: u32 = 0x1000;
const NTTERMINATEPROCESS_DEMO_ID: u32 = 0x1001;

core::arch::global_asm!(
    ".text",
    ".global sud_call_pe_entry",
    ".type sud_call_pe_entry,@function",
    "sud_call_pe_entry:",
    // Save the SysV callee-saved registers before switching stacks.
    "push %rbp",
    "mov %rsp, %rbp",
    "push %rbx",
    "push %r12",
    "push %r13",
    "push %r14",
    "push %r15",
    "mov %rdi, %r12", // PE entry point
    "mov %rsi, %r14", // top of the guest stack
    "mov %rsp, %r13", // host stack to restore after the PE entry returns
    "mov %r14, %rsp",
    "and $-16, %rsp",
    "sub $0x20, %rsp", // Microsoft x64 32-byte shadow space
    "xor %ecx, %ecx",
    "xor %edx, %edx",
    "xor %r8d, %r8d",
    "xor %r9d, %r9d",
    "call *%r12",
    "mov %r13, %rsp",
    "lea -40(%rbp), %rsp",
    "pop %r15",
    "pop %r14",
    "pop %r13",
    "pop %r12",
    "pop %rbx",
    "pop %rbp",
    "ret",
    ".size sud_call_pe_entry,.-sud_call_pe_entry",
    // A private restorer keeps rt_sigreturn's syscall instruction inside the
    // native ELF executable range registered as the SUD exclusion interval.
    ".global sud_rt_sigreturn",
    ".type sud_rt_sigreturn,@function",
    "sud_rt_sigreturn:",
    "mov $15, %rax",
    "syscall",
    "ud2",
    ".size sud_rt_sigreturn,.-sud_rt_sigreturn",
    options(att_syntax)
);

unsafe extern "C" {
    fn sud_call_pe_entry(entry: usize, guest_stack_top: usize) -> u64;
    fn sud_rt_sigreturn();
}

pub unsafe fn call_pe_entry(entry: usize, guest_stack_top: usize) -> u64 {
    // SAFETY: the assembly wrapper documents and implements the SysV-to-MS x64
    // boundary, switches to the provided guest stack and restores host registers.
    unsafe { sud_call_pe_entry(entry, guest_stack_top) }
}

pub struct GuestStack {
    base: *mut u8,
    len: usize,
}

impl GuestStack {
    pub fn new(len: usize) -> Result<Self, Box<dyn Error>> {
        let page = page_size()?;
        let len = align_up(len, page).ok_or("guest stack size overflow")?;
        // SAFETY: anonymous private writable mapping; MAP_FAILED is checked.
        let base = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self {
            base: base.cast(),
            len,
        })
    }

    pub fn top(&self) -> usize {
        self.base as usize + self.len
    }

    pub fn range(&self) -> (usize, usize) {
        (self.base as usize, self.len)
    }
}

impl Drop for GuestStack {
    fn drop(&mut self) {
        // SAFETY: base/len are owned by this object and came from mmap.
        unsafe { libc::munmap(self.base.cast(), self.len) };
    }
}

pub struct GuestThunks {
    base: *mut u8,
    len: usize,
    nt_write_file: usize,
    nt_terminate_process: usize,
    write_file: usize,
    exit_process: usize,
    get_std_handle: usize,
}

#[derive(Clone, Copy)]
enum ThunkKind {
    NtWriteFile,
    NtTerminateProcess,
    WriteFile,
    ExitProcess,
    GetStdHandle,
}

fn thunk_kind(dll: &str, name: &str) -> Option<ThunkKind> {
    let dll = dll.to_ascii_lowercase();
    match (dll.as_str(), name) {
        ("ntdll.dll", "NtWriteFile") => Some(ThunkKind::NtWriteFile),
        ("ntdll.dll", "NtTerminateProcess") => Some(ThunkKind::NtTerminateProcess),
        ("kernel32.dll" | "kernelbase.dll", "WriteFile") => Some(ThunkKind::WriteFile),
        ("kernel32.dll" | "kernelbase.dll", "ExitProcess") => Some(ThunkKind::ExitProcess),
        ("kernel32.dll" | "kernelbase.dll", "GetStdHandle") => Some(ThunkKind::GetStdHandle),
        _ => None,
    }
}

impl GuestThunks {
    pub fn new() -> Result<Self, Box<dyn Error>> {
        let len = page_size()?;
        // SAFETY: private anonymous page is writable while code is emitted.
        let allocation = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if allocation == libc::MAP_FAILED {
            return Err(io::Error::last_os_error().into());
        }
        let base = allocation.cast::<u8>();
        let mut cursor = 0usize;
        let nt_write_file = emit(base, &mut cursor, &nt_stub(NTWRITEFILE_DEMO_ID))?;
        let nt_terminate_process = emit(base, &mut cursor, &nt_stub(NTTERMINATEPROCESS_DEMO_ID))?;
        let write_file = emit(base, &mut cursor, &write_file_stub())?;
        let exit_process = emit(base, &mut cursor, &exit_process_stub())?;
        let get_std_handle = emit(base, &mut cursor, &get_std_handle_stub())?;
        // SAFETY: the full page is owned by this object and now contains only
        // generated code, so make it executable and no longer writable.
        if unsafe { libc::mprotect(allocation, len, libc::PROT_READ | libc::PROT_EXEC) } != 0 {
            unsafe { libc::munmap(allocation, len) };
            return Err(io::Error::last_os_error().into());
        }
        Ok(Self {
            base,
            len,
            nt_write_file,
            nt_terminate_process,
            write_file,
            exit_process,
            get_std_handle,
        })
    }

    pub fn supports(dll: &str, name: &str) -> bool {
        thunk_kind(dll, name).is_some()
    }

    pub fn resolve(&self, dll: &str, name: &str) -> Option<usize> {
        match thunk_kind(dll, name)? {
            ThunkKind::NtWriteFile => Some(self.nt_write_file),
            ThunkKind::NtTerminateProcess => Some(self.nt_terminate_process),
            ThunkKind::WriteFile => Some(self.write_file),
            ThunkKind::ExitProcess => Some(self.exit_process),
            ThunkKind::GetStdHandle => Some(self.get_std_handle),
        }
    }
}

impl Drop for GuestThunks {
    fn drop(&mut self) {
        // SAFETY: base/len are owned by this object and came from mmap.
        unsafe { libc::munmap(self.base.cast(), self.len) };
    }
}

fn emit(base: *mut u8, cursor: &mut usize, bytes: &[u8]) -> Result<usize, Box<dyn Error>> {
    let start = *cursor;
    let end = start
        .checked_add(bytes.len())
        .ok_or("thunk page overflow")?;
    if end > page_size()? {
        return Err("generated thunk page is full".into());
    }
    // SAFETY: caller owns the RW mapping and the bounds check covers the write.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(start), bytes.len()) };
    *cursor = end;
    Ok(unsafe { base.add(start) as usize })
}

fn nt_stub(id: u32) -> Vec<u8> {
    let mut code = vec![0x4c, 0x8b, 0xd1, 0xb8]; // mov r10,rcx; mov eax,imm32
    code.extend_from_slice(&id.to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05, 0xc3]); // syscall; ret
    code
}

fn write_file_stub() -> Vec<u8> {
    // Win32 WriteFile(hFile, buffer, length, written, overlapped) is adapted
    // to the nine-argument NtWriteFile stack layout. IO_STATUS_BLOCK and
    // byte-offset are null in this minimal implementation.
    vec![
        0x48,
        0x83,
        0xec,
        0x58, // sub rsp,0x58 (preserve alignment and 5 stack args)
        0x48,
        0x89,
        0x54,
        0x24,
        0x30, // [rsp+30]=buffer (RDX)
        0x4c,
        0x89,
        0x44,
        0x24,
        0x38, // [rsp+38]=length (R8)
        0x4c,
        0x8b,
        0xd1, // mov r10,rcx (file handle)
        0x31,
        0xd2, // xor edx,edx
        0x45,
        0x31,
        0xc0, // xor r8d,r8d
        0x45,
        0x31,
        0xc9, // xor r9d,r9d
        0x48,
        0xc7,
        0x44,
        0x24,
        0x28,
        0,
        0,
        0,
        0, // IOSB null
        0x48,
        0xc7,
        0x44,
        0x24,
        0x40,
        0,
        0,
        0,
        0, // offset null
        0x48,
        0xc7,
        0x44,
        0x24,
        0x48,
        0,
        0,
        0,
        0, // key null
        0xb8,
        (NTWRITEFILE_DEMO_ID & 0xff) as u8,
        ((NTWRITEFILE_DEMO_ID >> 8) & 0xff) as u8,
        ((NTWRITEFILE_DEMO_ID >> 16) & 0xff) as u8,
        ((NTWRITEFILE_DEMO_ID >> 24) & 0xff) as u8,
        0x0f,
        0x05, // syscall
        0x48,
        0x83,
        0xc4,
        0x58, // add rsp,0x58
        0x48,
        0x85,
        0xc0, // test rax,rax (NTSTATUS 0 -> TRUE)
        0x0f,
        0x94,
        0xc0, // sete al
        0x0f,
        0xb6,
        0xc0, // movzx eax,al
        0xc3,
    ]
}

fn exit_process_stub() -> Vec<u8> {
    // ExitProcess(status): convert to NtTerminateProcess(current-process,status).
    vec![
        0x48,
        0x89,
        0xca, // mov rdx,rcx
        0x49,
        0xc7,
        0xc2,
        0xff,
        0xff,
        0xff,
        0xff, // mov r10,-1
        0xb8,
        (NTTERMINATEPROCESS_DEMO_ID & 0xff) as u8,
        ((NTTERMINATEPROCESS_DEMO_ID >> 8) & 0xff) as u8,
        ((NTTERMINATEPROCESS_DEMO_ID >> 16) & 0xff) as u8,
        ((NTTERMINATEPROCESS_DEMO_ID >> 24) & 0xff) as u8,
        0x0f,
        0x05,
        0xc3,
    ]
}

fn get_std_handle_stub() -> Vec<u8> {
    // GetStdHandle(STD_OUTPUT_HANDLE) returns the Win32 pseudo-handle -11.
    vec![
        0x48, 0xc7, 0xc0, 0xf5, 0xff, 0xff, 0xff, // mov rax,-11
        0xc3,
    ]
}

pub(crate) fn rt_sigreturn_address() -> unsafe extern "C" fn() {
    sud_rt_sigreturn
}

fn page_size() -> Result<usize, Box<dyn Error>> {
    // SAFETY: sysconf has no pointer arguments.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if size <= 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(size as usize)
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    value.checked_add(align - 1).map(|v| v & !(align - 1))
}
