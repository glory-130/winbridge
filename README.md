# WinBridge

WinBridge is an experimental Linux x86_64 compatibility prototype written in Rust 2021. It provides a small native PE32+ loader built around Linux Syscall User Dispatch (SUD), with Wine as a fallback for programs outside the prototype's supported subset.

The `winbridge` command opens the application dashboard. Run `winbridge /path/to/program.exe` to launch a Windows executable directly.

## Project status

WinBridge is an early prototype, not a replacement for Wine or Proton. The SUD execution path only supports a small demonstration-oriented subset of Windows PE applications. Wine is recommended for general Windows software.

## Features

- Scan selected folders for Windows PE executables and show their architecture, file location, size, and embedded icon.
- Browse applications in list or grid view, search, and keep favorites between sessions.
- Hide selected applications from regular lists and reveal them from a code-protected page.
- Inspect executables found under common Program Files locations in the active Wine prefix.
- Find Roblox Player executables installed in a Wine user's local Roblox version folder.
- Launch applications through SUD when the small supported subset applies, or through Wine otherwise.
- Check PE imports before mapping the guest image, so unsupported programs can fall back without a second image-sized allocation.
- Track programs started from the dashboard and request a normal stop or a force stop.
- Review captured launch output and compatibility hints in the Running page.
- Avoid starting a second tracked copy of the same application while it is already running.
- Run uninstallers registered in the active Wine prefix.

The installed-application categories use known executable names and folder names. They do not prove when a program was installed or whether a file is safe.

## Requirements

- Linux x86_64.
- Rust and Cargo 1.78 or later for a manual build. The installer bootstraps the stable toolchain if Cargo is missing.
- Python 3.10 or later.
- A C compiler available as `cc` (or selected with `CC`).
- A web browser for the dashboard.
- Wine is optional for the SUD demonstration and recommended for general Windows applications.

If Cargo is missing, the installer downloads the official rustup bootstrap script over HTTPS and installs the minimal stable Rust toolchain in the current user's account; no root access is required. This automatic bootstrap needs `curl` or `wget` and an internet connection. The installer does not use a distribution package manager. Python 3.10+, a C compiler, and a web browser are still required. The first Cargo build downloads Rust dependencies from crates.io. The native SUD loader currently targets Linux x86_64 only; the installer does not make WinBridge compatible with every Linux architecture or kernel.

## Install from GitHub

~~~sh
git clone https://github.com/glory-130/winbridge.git
cd winbridge
./install.sh
~~~

Open a new terminal after installation, then run:

~~~sh
winbridge
~~~

The installer builds the release binary in the current user's data directory, creates application-menu shortcuts, and installs these commands under `~/.local/bin`:

- `winbridge`: open the dashboard, or pass an executable path to launch it.
- `winbridge-demo`: run the bundled PE demonstration.
- `winbridge-uninstall`: remove WinBridge and its launchers. User favorites are preserved.

If the command is not found, open a new terminal so the shell can reload its PATH.

To launch an executable directly:

~~~sh
winbridge "/path/to/application.exe"
~~~

The installer checks for Linux x86_64, Cargo, Python 3.10+, and a C compiler. It does not install Wine or system packages automatically.

## Build and run from source

Build and launch the bundled example:

~~~sh
cargo run --locked -- examples/hello.exe
~~~

Run the development launcher instead:

~~~sh
./run-demo.sh examples/hello.exe
~~~

Set `SUD_ONLY=1` to disable the Wine fallback and inspect the SUD path:

~~~sh
SUD_ONLY=1 ./run-demo.sh examples/hello.exe
~~~

To rebuild the included PE example, install an x86_64 MinGW-w64 cross-compiler and run:

~~~sh
x86_64-w64-mingw32-gcc \
  -O2 -ffreestanding -fno-stack-protector \
  -fno-asynchronous-unwind-tables -fno-unwind-tables -nostdlib \
  -Wl,--entry,entry -Wl,--subsystem,console \
  -Wl,--image-base,0x140000000 -Wl,--dynamicbase \
  -o examples/hello.exe examples/hello.c examples/hello.S -lkernel32
~~~

## Dashboard

Run `./start-gui.sh` from the source directory to open the dashboard. The **Applications** page scans common Downloads and Desktop folders plus the bundled examples; **Add New Application** adds another folder to the scan. **Installed** lists PE executables found in the active Wine prefix. **Favorites** stores saved applications between sessions. **Running** tracks programs launched from the dashboard and provides stop controls.

To hide an application, first create a personal access code in **Settings**, then use the eye button on an application row or card. Hidden applications disappear from the normal Applications, Installed, Favorites, and Running lists. To access them, open **Settings** and select the small lock icon beside “Privacy code,” or use `Ctrl+Shift+H`, then enter the code. Unlock expires after five minutes, and the private page also has a manual Lock button. The code is stored as a PBKDF2-HMAC-SHA256 hash; hidden paths and the hash are saved in `~/.config/winbridge/privacy.json` with restrictive file permissions where supported.

This feature is for keeping entries out of the WinBridge dashboard. It does not encrypt the executable, remove it from Wine, or prevent another person with access to the same Linux account from reading files or configuration.

The dashboard can only track and stop processes it started. Its Wine uninstall action is limited to applications registered with Wine in the active prefix.

## PyCharm's top menu is hidden

Recent JetBrains versions may collapse the main menu under a hamburger menu. In PyCharm launched through Wine, press `Alt+\` to expand it. To keep it visible, open Settings with `Ctrl+Alt+S`, then select **Appearance & Behavior → Appearance → Main menu → Show above Main Toolbar**. This is a PyCharm interface setting. See the [official PyCharm New UI guide](https://www.jetbrains.com/help/pycharm/new-ui.html).

## How the SUD prototype works

- `pe_loader.rs` reads DOS, COFF, and PE32+ headers, maps the image and sections, applies `IMAGE_REL_BASED_DIR64` base relocations, resolves the supported imports, and protects mapped sections according to their PE flags.
- `sud_handler.rs` configures `PR_SET_SYSCALL_USER_DISPATCH`, installs a `SIGSYS` handler with an alternate signal stack, and switches the dispatch selector while native code handles an intercepted call.
- `abi_trampoline.rs` switches from the System V AMD64 calling convention to Microsoft x64, including its 32-byte shadow space.
- `main.rs` creates a minimal TEB/PEB with `mmap` and sets the guest TEB address in `GS` using `ARCH_SET_GS`.

The demonstration uses private IDs `0x1000` and `0x1001` for its `NtWriteFile`-style output and `NtTerminateProcess`-style exit calls. These are not Windows NT syscall numbers. The minimal import stubs include `kernel32/kernelbase!WriteFile`, `GetStdHandle`, and `ExitProcess`.

## Compatibility limits

The loader only targets Linux x86_64 and PE AMD64 executables. It does not implement the Windows API or general Windows process semantics. General DLL imports, TLS, structured exceptions, a Windows heap, Windows process and thread management, and most Windows APIs are not implemented. PE32/i386 executables and unsupported imports are handed to Wine when Wine is installed.

The loader checks the PE import table before creating the guest image mapping. That avoids image-sized allocation and copying for executables whose imports already require Wine. It improves startup for rejected SUD candidates; it does not make the Windows API surface broader or establish that SUD is faster than Wine for general applications. Performance comparisons need to use the same program and workload.

WinBridge accepts Windows PE .exe files. A .dmg is a macOS disk image, and its .app/.pkg contents target macOS; Linux SUD and Wine cannot install or run those as Linux applications. Use a Linux build of the software, such as a .deb, .rpm, AppImage, or Flatpak.

WinBridge SUD is a small demonstration runtime, not a general Windows compatibility layer. Roblox Player may install under Wine, but Roblox developer staff have explained that Hyperion is not compatible with Wine; the PE can therefore be present on disk while the player fails to start. WinBridge does not disable or bypass anti-cheat checks. Launch diagnostics appear in **Running → Launch output**. See the [Roblox Developer Forum explanation](https://devforum.roblox.com/t/roblox-on-linux-everything-summarized-in-1-post-updated/3236696?page=3).

SUD support depends on the running Linux kernel and environment. If the kernel or sandbox rejects SUD, the launcher tries Wine unless `SUD_ONLY=1` is set. Wine compatibility depends on the Wine version and distribution setup.

## Security

SUD is not a security boundary or sandbox. A PE running through the native prototype executes machine code inside the WinBridge process with the current user's permissions. Only launch executables you trust.

## License

No license file has been added yet. Choose and add a license before granting others reuse or redistribution rights.
