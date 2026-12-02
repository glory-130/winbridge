#!/usr/bin/env python3
"""Local, dependency-free dashboard for the PE/SUD prototype."""

from __future__ import annotations

import json
import base64
import hashlib
import hmac
import os
import signal
import secrets
import shutil
import struct
import subprocess
import threading
import time
import webbrowser
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlparse


APP_DIR = Path(__file__).resolve().parents[1]
WEB_DIR = Path(__file__).resolve().parent
MAX_FILES = 1200
MAX_INSTALLED = 3000
MAX_DEPTH = 4
MAX_ICON_BYTES = 512 * 1024
MAX_JOB_OUTPUT = 12 * 1024
lock = threading.RLock()
launch_lock = threading.Lock()
apps: dict[str, dict] = {}
installed_apps: dict[str, dict] = {}
roots: list[Path] = []
jobs: list[dict] = []
config_setting = os.environ.get("XDG_CONFIG_HOME")
config_root = Path(config_setting).expanduser() if config_setting else Path.home() / ".config"
favorites_file = config_root / "winbridge" / "favorites.json"
privacy_file = config_root / "winbridge" / "privacy.json"
favorite_paths: set[str] = set()
hidden_paths: set[str] = set()
privacy_settings: dict[str, str] = {}
hidden_sessions: dict[str, float] = {}
unlock_failures: list[float] = []
icon_cache: dict[str, tuple[int, int, str]] = {}
SYSTEM_EXE_NAMES = {
    "iexplore.exe", "wmplayer.exe", "wordpad.exe", "notepad.exe", "mspaint.exe",
    "explorer.exe", "regedit.exe", "cmd.exe", "taskmgr.exe", "control.exe",
    "rundll32.exe", "conhost.exe", "dllhost.exe", "svchost.exe", "services.exe",
}
SYSTEM_PROGRAM_DIRS = {
    "internet explorer", "windows media player", "windows nt", "windows photo viewer",
    "windows mail", "windows accessories",
}


def initial_roots() -> list[Path]:
    home = Path.home()
    candidates = [
        home / "Téléchargements",
        home / "Downloads",
        home / "Bureau",
        home / "Desktop",
        APP_DIR / "examples",
    ]
    found: list[Path] = []
    for candidate in candidates:
        try:
            path = candidate.resolve(strict=True)
        except OSError:
            continue
        if path.is_dir() and path not in found:
            found.append(path)
    return found


def pe_architecture(path: Path) -> tuple[str, str]:
    """Return a small PE machine/optional-header classification."""
    try:
        with path.open("rb") as stream:
            if stream.read(2) != b"MZ":
                return "Invalid", "unsupported"
            stream.seek(0x3C)
            offset_raw = stream.read(4)
            if len(offset_raw) != 4:
                return "Invalid", "unsupported"
            pe_offset = struct.unpack("<I", offset_raw)[0]
            if pe_offset > 16 * 1024 * 1024:
                return "Invalid", "unsupported"
            stream.seek(pe_offset)
            header = stream.read(26)
    except OSError:
        return "Unavailable", "unsupported"

    if len(header) < 26 or header[:4] != b"PE\0\0":
        return "Invalid", "unsupported"
    machine = struct.unpack_from("<H", header, 4)[0]
    optional_magic = struct.unpack_from("<H", header, 24)[0]
    if machine == 0x8664 and optional_magic == 0x20B:
        return "AMD64 · PE32+", "sud"
    if machine == 0x014C and optional_magic == 0x10B:
        return "Intel x86 · PE32", "wine"
    if machine == 0xAA64 and optional_magic == 0x20B:
        return "ARM64 · PE32+", "unsupported"
    return f"Machine 0x{machine:04X}", "unsupported"


def pe_icon_data_uri(path: Path) -> str | None:
    """Extract the first usable PE group icon and return it as an ICO data URI."""
    try:
        with path.open("rb") as stream:
            file_size = path.stat().st_size

            def read_at(offset: int, size: int) -> bytes:
                if offset < 0 or size < 0 or offset + size > file_size:
                    return b""
                stream.seek(offset)
                return stream.read(size)

            dos = read_at(0, 64)
            if len(dos) != 64 or dos[:2] != b"MZ":
                return None
            pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
            coff = read_at(pe_offset, 24)
            if len(coff) != 24 or coff[:4] != b"PE\0\0":
                return None
            section_count = struct.unpack_from("<H", coff, 6)[0]
            optional_size = struct.unpack_from("<H", coff, 20)[0]
            optional_offset = pe_offset + 24
            optional = read_at(optional_offset, optional_size)
            if len(optional) != optional_size or len(optional) < 64:
                return None
            magic = struct.unpack_from("<H", optional)[0]
            if magic == 0x10B:
                directory_offset, count_offset = 96, 92
            elif magic == 0x20B:
                directory_offset, count_offset = 112, 108
            else:
                return None
            if len(optional) < directory_offset + 24 or struct.unpack_from("<I", optional, count_offset)[0] < 3:
                return None
            resource_rva, resource_size = struct.unpack_from("<II", optional, directory_offset + 16)
            size_of_headers = struct.unpack_from("<I", optional, 60)[0]
            if not resource_rva or resource_size < 16 or resource_size > 64 * 1024 * 1024:
                return None

            section_table = optional_offset + optional_size
            sections = []
            for index in range(min(section_count, 96)):
                entry = read_at(section_table + index * 40, 40)
                if len(entry) != 40:
                    return None
                virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", entry, 8)
                sections.append((virtual_address, max(virtual_size, raw_size), raw_size, raw_offset))

            def rva_to_offset(rva: int, size: int = 1) -> int | None:
                if rva < size_of_headers and rva + size <= size_of_headers and rva + size <= file_size:
                    return rva
                for virtual_address, span, raw_size, raw_offset in sections:
                    delta = rva - virtual_address
                    if 0 <= delta and delta + size <= raw_size and raw_offset + delta + size <= file_size:
                        return raw_offset + delta
                    if 0 <= delta < span and size == 0:
                        return raw_offset + delta
                return None

            resource_offset = rva_to_offset(resource_rva, 16)
            if resource_offset is None:
                return None

            def entries(directory_rel: int) -> list[tuple[int | None, int, bool]]:
                if directory_rel < 0 or directory_rel + 16 > resource_size:
                    return []
                header = read_at(resource_offset + directory_rel, 16)
                if len(header) != 16:
                    return []
                named, numbered = struct.unpack_from("<HH", header, 12)
                count = min(named + numbered, 4096)
                result = []
                for index in range(count):
                    item_rel = directory_rel + 16 + index * 8
                    if item_rel + 8 > resource_size:
                        break
                    item = read_at(resource_offset + item_rel, 8)
                    if len(item) != 8:
                        break
                    raw_name, raw_child = struct.unpack("<II", item)
                    resource_id = None if raw_name & 0x80000000 else raw_name & 0xFFFF
                    result.append((resource_id, raw_child & 0x7FFFFFFF, bool(raw_child & 0x80000000)))
                return result

            def child(directory_rel: int, resource_id: int) -> tuple[int, bool] | None:
                for entry_id, child_rel, is_directory in entries(directory_rel):
                    if entry_id == resource_id:
                        return child_rel, is_directory
                return None

            def blob(node_rel: int, is_directory: bool, depth: int = 0) -> bytes | None:
                if depth > 4:
                    return None
                if is_directory:
                    for _entry_id, next_rel, next_is_directory in entries(node_rel):
                        value = blob(next_rel, next_is_directory, depth + 1)
                        if value:
                            return value
                    return None
                if node_rel + 16 > resource_size:
                    return None
                data_entry = read_at(resource_offset + node_rel, 16)
                if len(data_entry) != 16:
                    return None
                data_rva, data_size = struct.unpack_from("<II", data_entry)
                if data_size < 1 or data_size > MAX_ICON_BYTES:
                    return None
                data_offset = rva_to_offset(data_rva, data_size)
                if data_offset is None:
                    return None
                value = read_at(data_offset, data_size)
                return value if len(value) == data_size else None

            group_type = child(0, 14)  # RT_GROUP_ICON
            if group_type is None or not group_type[1]:
                return None
            for _group_id, group_rel, group_is_directory in entries(group_type[0]):
                group = blob(group_rel, group_is_directory)
                if not group or len(group) < 6:
                    continue
                reserved, icon_type, count = struct.unpack_from("<HHH", group)
                if reserved != 0 or icon_type != 1 or not 1 <= count <= 64 or len(group) < 6 + count * 14:
                    continue
                icon_payloads = []
                icon_entries = []
                total_size = 6 + count * 16
                valid_group = True
                for index in range(count):
                    entry = group[6 + index * 14 : 6 + (index + 1) * 14]
                    icon_id = struct.unpack_from("<H", entry, 12)[0]
                    icon_type_node = child(0, 3)  # RT_ICON
                    icon_name_node = child(icon_type_node[0], icon_id) if icon_type_node and icon_type_node[1] else None
                    image = blob(icon_name_node[0], icon_name_node[1]) if icon_name_node else None
                    if not image:
                        valid_group = False
                        break
                    icon_payloads.append(image)
                    icon_entries.append((entry, len(image)))
                    total_size += len(image)
                    if total_size > 4 * MAX_ICON_BYTES:
                        valid_group = False
                        break
                if not valid_group:
                    continue
                ico = bytearray(struct.pack("<HHH", 0, 1, count))
                image_offset = 6 + count * 16
                for (entry, image_size), image in zip(icon_entries, icon_payloads):
                    ico.extend(struct.pack(
                        "<BBBBHHII",
                        entry[0], entry[1], entry[2], 0,
                        *struct.unpack_from("<HH", entry, 4),
                        image_size, image_offset,
                    ))
                    image_offset += image_size
                for image in icon_payloads:
                    ico.extend(image)
                return "data:image/x-icon;base64," + base64.b64encode(ico).decode("ascii")
    except (OSError, struct.error, OverflowError):
        return None
    return None


def load_favorites() -> None:
    try:
        data = json.loads(favorites_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if isinstance(data, list):
        with lock:
            favorite_paths.update(value for value in data if isinstance(value, str) and value)


def save_favorites(paths: set[str]) -> None:
    favorites_file.parent.mkdir(parents=True, exist_ok=True)
    temporary = favorites_file.with_suffix(".tmp")
    temporary.write_text(json.dumps(sorted(paths), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, favorites_file)


def load_privacy() -> None:
    try:
        data = json.loads(privacy_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not isinstance(data, dict):
        return
    paths = data.get("hidden_paths", [])
    with lock:
        hidden_paths.update(
            str(Path(value).expanduser().resolve())
            for value in paths if isinstance(value, str) and value
        )
        salt, code_hash = data.get("salt"), data.get("code_hash")
        if isinstance(salt, str) and isinstance(code_hash, str):
            privacy_settings.update(salt=salt, code_hash=code_hash)


def save_privacy(paths: set[str], settings: dict[str, str]) -> None:
    directory = privacy_file.parent
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    temporary = privacy_file.with_suffix(".tmp")
    payload = {"hidden_paths": sorted(paths), **settings}
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    os.replace(temporary, privacy_file)
    try:
        os.chmod(privacy_file, 0o600)
    except OSError:
        pass


def verify_access_code(code: str) -> bool:
    with lock:
        salt_hex = privacy_settings.get("salt")
        expected_hex = privacy_settings.get("code_hash")
    if not salt_hex or not expected_hex:
        return False
    try:
        actual = hashlib.pbkdf2_hmac("sha256", code.encode("utf-8"), bytes.fromhex(salt_hex), 310_000, dklen=32)
        expected = bytes.fromhex(expected_hex)
    except (ValueError, UnicodeEncodeError):
        return False
    return hmac.compare_digest(actual, expected)


def cached_pe_icon(path: Path) -> str | None:
    try:
        info = path.stat()
    except OSError:
        return None
    key = str(path.resolve())
    with lock:
        cached = icon_cache.get(key)
        if cached and cached[0] == info.st_mtime_ns and cached[1] == info.st_size:
            return cached[2]
    icon = pe_icon_data_uri(path)
    if icon:
        with lock:
            if len(icon_cache) >= 64 and key not in icon_cache:
                icon_cache.pop(next(iter(icon_cache)))
            icon_cache[key] = (info.st_mtime_ns, info.st_size, icon)
    return icon


def wine_uninstall_entries() -> tuple[list[dict[str, str]], str | None]:
    """Return Wine's registered uninstall entries for the active prefix."""
    wine = shutil.which("wine")
    if wine is None:
        return [], "Wine is not installed."
    environment = os.environ.copy()
    environment["WINEPREFIX"] = str(wine_prefix_path())
    environment["WINEDEBUG"] = "-all"
    try:
        result = subprocess.run(
            [wine, "uninstaller", "--list"],
            cwd=APP_DIR,
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return [], f"Could not read the Wine uninstaller list: {error}"
    output = result.stdout + "\n" + result.stderr
    entries = []
    for line in output.splitlines():
        if "|||" not in line:
            continue
        uninstall_id, display_name = line.split("|||", 1)
        uninstall_id = uninstall_id.strip()
        display_name = display_name.strip()
        if uninstall_id and display_name:
            entries.append({"id": uninstall_id, "name": display_name})
    if result.returncode != 0 and not entries:
        message = (result.stderr or result.stdout).strip()
        return [], message or f"Wine exited with code {result.returncode}."
    entries.sort(key=lambda item: item["name"].casefold())
    return entries, None


def scan_directory(directory: Path) -> int:
    """Index executable files below one user-selected directory."""
    try:
        root = directory.resolve(strict=True)
    except OSError:
        return 0
    if not root.is_dir():
        return 0

    added = 0
    for current, directory_names, file_names in os.walk(root, followlinks=False):
        current_path = Path(current)
        depth = len(current_path.relative_to(root).parts)
        if depth >= MAX_DEPTH:
            directory_names[:] = []
        else:
            directory_names[:] = [name for name in directory_names if not name.startswith(".")]

        for file_name in file_names:
            if not file_name.lower().endswith(".exe"):
                continue
            path = current_path / file_name
            try:
                if path.is_symlink():
                    continue
                info = path.stat(follow_symlinks=False)
                if not path.is_file() or info.st_size > 4 * 1024**3:
                    continue
                arch, mode = pe_architecture(path)
                key = str(path.resolve())
            except OSError:
                continue
            with lock:
                previous = apps.get(key)
                apps[key] = {
                    "path": key,
                    "name": path.name,
                    "folder": str(path.parent),
                    "size": info.st_size,
                    "architecture": arch,
                    "mode": mode,
                    "modified": info.st_mtime,
                }
            if previous is None:
                added += 1
            if len(apps) >= MAX_FILES:
                return added
    return added


def refresh_apps() -> int:
    with lock:
        current_roots = list(roots)
        apps.clear()
    added = 0
    for root in current_roots:
        added += scan_directory(root)
        if len(apps) >= MAX_FILES:
            break
    return added


def wine_prefix_path() -> Path:
    configured = os.environ.get("WINEPREFIX")
    prefix = Path(configured).expanduser() if configured else Path.home() / ".wine"
    return prefix.resolve()


def installed_category(path: Path, prefix: Path) -> str:
    """Classify common Windows components separately from other installed EXEs."""
    name = path.name.lower()
    if name in SYSTEM_EXE_NAMES:
        return "system"
    try:
        relative = path.relative_to(prefix / "drive_c")
    except ValueError:
        return "added"
    parts = [part.lower() for part in relative.parts]
    if parts and parts[0] == "windows":
        return "system"
    if any(part in SYSTEM_PROGRAM_DIRS for part in parts[:-1]):
        return "system"
    return "added"


def compatibility_warning(path: str) -> str | None:
    """Explain known Wine incompatibilities without trying to bypass them."""
    name = Path(path).name.casefold()
    if name in {"robloxplayerbeta.exe", "robloxplayer.exe", "robloxplayerinstaller.exe"}:
        return (
            "Roblox Player currently does not start with standard Wine: Roblox's "
            "Hyperion compatibility layer is not supported there. WinBridge SUD only "
            "handles its small demo syscall subset; it cannot provide full Windows "
            "compatibility or bypass Hyperion."
        )
    return None


def refresh_installed() -> str:
    """Index app executables under the active Wine prefix's Program Files."""
    prefix = wine_prefix_path()
    search_roots = [
        prefix / "drive_c" / "Program Files",
        prefix / "drive_c" / "Program Files (x86)",
        prefix / "drive_c" / "windows",
    ]
    roblox_version_roots: set[Path] = set()
    users_root = prefix / "drive_c" / "users"
    try:
        for user_dir in users_root.iterdir():
            versions = user_dir / "AppData" / "Local" / "Roblox" / "Versions"
            if user_dir.is_symlink() or not user_dir.is_dir() or not versions.is_dir():
                continue
            for version_dir in versions.iterdir():
                if not version_dir.is_symlink() and version_dir.is_dir() and version_dir.name.lower().startswith("version-"):
                    search_roots.append(version_dir)
                    roblox_version_roots.add(version_dir)
    except OSError:
        pass
    found: dict[str, dict] = {}
    ignored_parts = {"jbr", "runtime", "helpers", "plugins", "common files"}
    ignored_names = ("unins", "uninstall", "crashpad", "jcef_helper", "fsnotifier", "robloxcrashhandler")
    for root in search_roots:
        if not root.is_dir():
            continue
        for current, directory_names, file_names in os.walk(root, followlinks=False):
            current_path = Path(current)
            depth = len(current_path.relative_to(root).parts)
            if root.name.lower() == "windows":
                if depth == 0:
                    directory_names[:] = [
                        name for name in directory_names
                        if name.lower() in {"system32", "syswow64", "system"}
                    ]
                else:
                    directory_names[:] = []
            elif root in roblox_version_roots:
                directory_names[:] = []
            elif depth >= MAX_DEPTH:
                directory_names[:] = []
            else:
                directory_names[:] = [
                    name for name in directory_names
                    if not name.startswith(".") and name.lower() not in ignored_parts
                ]
            for file_name in file_names:
                if not file_name.lower().endswith(".exe"):
                    continue
                lowered = file_name.lower()
                if lowered.startswith(ignored_names):
                    continue
                candidate = current_path / file_name
                try:
                    if candidate.is_symlink():
                        continue
                    info = candidate.stat(follow_symlinks=False)
                    if not candidate.is_file() or info.st_size > 4 * 1024**3:
                        continue
                    architecture, _mode = pe_architecture(candidate)
                    key = str(candidate.resolve())
                except OSError:
                    continue
                found[key] = {
                    "path": key,
                    "name": candidate.name,
                    "folder": str(candidate.parent),
                    "size": info.st_size,
                    "architecture": architecture,
                    "category": installed_category(candidate, prefix),
                    "mode": "wine",
                }
                if len(found) >= MAX_INSTALLED:
                    break
            if len(found) >= MAX_INSTALLED:
                break
    with lock:
        installed_apps.clear()
        installed_apps.update(found)
    return str(prefix)


def current_jobs() -> list[dict]:
    with lock:
        for job in jobs:
            process = job["process"]
            if job["state"] == "running":
                code = process.poll()
                if code is not None:
                    job["state"] = "finished"
                    job["exit_code"] = code
                    job["ended"] = time.time()
        return [
            {key: value for key, value in job.items() if key != "process"}
            for job in reversed(jobs[-100:])
        ]


def capture_job_output(job_id: str, stream) -> None:
    """Drain a launched process pipe and retain only a bounded diagnostic tail."""
    try:
        with stream:
            while True:
                chunk = stream.readline(4096)
                if not chunk:
                    break
                with lock:
                    job = next((item for item in jobs if item["id"] == job_id), None)
                    if job is not None:
                        job["output"] = (job.get("output", "") + chunk)[-MAX_JOB_OUTPUT:]
    except (OSError, ValueError):
        return


class Handler(SimpleHTTPRequestHandler):
    server_version = "WinBridgeDashboard/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(WEB_DIR), **kwargs)

    def log_message(self, _format: str, *args) -> None:
        # Keep terminal output quiet; the UI presents runtime errors.
        return

    def end_headers(self) -> None:
        if not getattr(self, "cacheable_response", False):
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def send_json(self, payload: dict, status: int = 200, headers: dict[str, str] | None = None) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def has_hidden_access(self) -> bool:
        try:
            cookies = SimpleCookie(self.headers.get("Cookie", ""))
            token = cookies.get("winbridge_hidden")
        except Exception:
            return False
        if token is None or not token.value:
            return False
        session_key = hashlib.sha256(token.value.encode("ascii", errors="ignore")).hexdigest()
        now = time.monotonic()
        with lock:
            expiry = hidden_sessions.get(session_key, 0)
            if expiry <= now:
                hidden_sessions.pop(session_key, None)
                return False
            return True

    def read_json(self) -> dict:
        size = int(self.headers.get("Content-Length", "0"))
        if size < 1 or size > 16_384:
            raise ValueError("Invalid request size")
        return json.loads(self.rfile.read(size).decode("utf-8"))

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/icon":
            values = parse_qs(urlparse(self.path).query).get("path", [])
            if not values:
                self.send_json({"error": "Icon not found."}, 404)
                return
            key = str(Path(values[0]).expanduser().resolve())
            with lock:
                known = key in apps or key in installed_apps
                concealed = key in hidden_paths
            if concealed and not self.has_hidden_access():
                self.send_json({"error": "Icon not found."}, 404)
                return
            if not known:
                self.send_json({"error": "Icon not found."}, 404)
                return
            icon_uri = cached_pe_icon(Path(key))
            if not icon_uri:
                self.send_json({"error": "No embedded icon is available."}, 404)
                return
            icon_bytes = base64.b64decode(icon_uri.partition(",")[2])
            self.cacheable_response = True
            self.send_response(200)
            self.send_header("Content-Type", "image/x-icon")
            self.send_header("Content-Length", str(len(icon_bytes)))
            self.send_header("Cache-Control", "private, max-age=3600")
            self.end_headers()
            self.wfile.write(icon_bytes)
            return
        if path == "/api/privacy":
            with lock:
                has_code = bool(privacy_settings.get("code_hash"))
            self.send_json({"has_code": has_code})
            return
        if path == "/api/hidden":
            if not self.has_hidden_access():
                self.send_json({"error": "Unlock the hidden applications first."}, 401)
                return
            refresh_apps()
            prefix = refresh_installed()
            active_jobs = {
                job["path"]: job
                for job in current_jobs()
                if job["state"] in ("running", "stopping")
            }
            with lock:
                installed_keys = set(installed_apps)
                records = []
                for key in sorted(hidden_paths, key=str.lower):
                    app = apps.get(key) or installed_apps.get(key)
                    if app is None:
                        app = {
                            "path": key, "name": Path(key).name, "folder": str(Path(key).parent),
                            "size": 0, "architecture": "Unavailable", "mode": "unsupported",
                            "category": "added",
                        }
                    records.append({
                        **app,
                        "installed": key in installed_keys,
                        "status": active_jobs[key]["state"].title() if key in active_jobs else "Hidden",
                        "job_id": active_jobs[key]["id"] if key in active_jobs else None,
                        "stop_forced": active_jobs[key].get("stop_forced", False) if key in active_jobs else False,
                        "favorite": key in favorite_paths,
                    })
            self.send_json({"apps": records, "prefix": prefix})
            return
        if path == "/api/apps":
            refresh_apps()
            active_states = {
                job["path"]: job["state"]
                for job in current_jobs()
                if job["state"] in ("running", "stopping")
            }
            with lock:
                result = [
                    {
                        **app,
                        "status": "Stopping" if active_states.get(app["path"]) == "stopping" else "Running" if app["path"] in active_states else "Ready",
                        "favorite": app["path"] in favorite_paths,
                    }
                    for app in sorted(apps.values(), key=lambda item: item["name"].lower())
                    if app["path"] not in hidden_paths
                ]
                root_list = [str(root) for root in roots]
            self.send_json({"apps": result, "roots": root_list})
            return
        if path == "/api/running":
            all_jobs = [job for job in current_jobs() if job["path"] not in hidden_paths]
            self.send_json({"jobs": all_jobs})
            return
        if path == "/api/uninstallers":
            entries, error = wine_uninstall_entries()
            self.send_json({"apps": entries, "error": error})
            return
        if path == "/api/installed":
            prefix = refresh_installed()
            active_states = {
                job["path"]: job["state"]
                for job in current_jobs()
                if job["state"] in ("running", "stopping")
            }
            with lock:
                result = [
                    {
                        **app,
                        "status": "Stopping" if active_states.get(app["path"]) == "stopping" else "Running" if app["path"] in active_states else "Installed",
                        "favorite": app["path"] in favorite_paths,
                    }
                    for app in sorted(installed_apps.values(), key=lambda item: item["name"].lower())
                    if app["path"] not in hidden_paths
                ]
            self.send_json({"apps": result, "prefix": prefix})
            return
        if path == "/api/status":
            self.send_json(
                {
                    "wine": shutil.which("wine") is not None,
                    "sud_loader": (APP_DIR / "run-demo.sh").is_file(),
                    "python": os.sys.version.split()[0],
                }
            )
            return
        if path == "/api/":
            self.path = "/"
        if path == "/" or path.startswith("/assets/"):
            super().do_GET()
            return
        self.send_json({"error": "Not found"}, 404)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            body = self.read_json()
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as error:
            self.send_json({"error": str(error)}, 400)
            return

        if path == "/api/privacy/code":
            new_code = body.get("code")
            current_code = body.get("current_code", "")
            if not isinstance(new_code, str) or not 4 <= len(new_code) <= 128:
                self.send_json({"error": "Use an access code between 4 and 128 characters."}, 400)
                return
            with lock:
                has_code = bool(privacy_settings.get("code_hash"))
                current_paths = set(hidden_paths)
            if has_code and (not isinstance(current_code, str) or not verify_access_code(current_code)):
                self.send_json({"error": "The current access code is incorrect."}, 403)
                return
            salt = secrets.token_bytes(16)
            code_hash = hashlib.pbkdf2_hmac("sha256", new_code.encode("utf-8"), salt, 310_000, dklen=32)
            settings = {"salt": salt.hex(), "code_hash": code_hash.hex()}
            try:
                save_privacy(current_paths, settings)
            except OSError as error:
                self.send_json({"error": f"Could not save privacy settings: {error}"}, 500)
                return
            with lock:
                privacy_settings.clear()
                privacy_settings.update(settings)
                hidden_sessions.clear()
            self.send_json({"ok": True, "has_code": True}, headers={"Set-Cookie": "winbridge_hidden=; HttpOnly; SameSite=Strict; Max-Age=0; Path=/api/"})
            return

        if path == "/api/hidden/unlock":
            code = body.get("code")
            if not isinstance(code, str) or not code:
                self.send_json({"error": "Enter your access code."}, 400)
                return
            now = time.monotonic()
            with lock:
                unlock_failures[:] = [stamp for stamp in unlock_failures if now - stamp < 60]
                if len(unlock_failures) >= 5:
                    self.send_json({"error": "Too many attempts. Wait one minute and try again."}, 429)
                    return
                has_code = bool(privacy_settings.get("code_hash"))
            if not has_code:
                self.send_json({"error": "Create an access code in Settings first."}, 400)
                return
            if not verify_access_code(code):
                with lock:
                    unlock_failures.append(now)
                self.send_json({"error": "Incorrect access code."}, 403)
                return
            token = secrets.token_urlsafe(32)
            session_key = hashlib.sha256(token.encode("ascii")).hexdigest()
            with lock:
                unlock_failures.clear()
                hidden_sessions[session_key] = time.monotonic() + 300
            cookie = f"winbridge_hidden={token}; HttpOnly; SameSite=Strict; Max-Age=300; Path=/api/"
            self.send_json({"ok": True, "expires_in": 300}, headers={"Set-Cookie": cookie})
            return

        if path == "/api/hidden/lock":
            try:
                cookies = SimpleCookie(self.headers.get("Cookie", ""))
                token = cookies.get("winbridge_hidden")
            except Exception:
                token = None
            if token is not None:
                session_key = hashlib.sha256(token.value.encode("ascii", errors="ignore")).hexdigest()
                with lock:
                    hidden_sessions.pop(session_key, None)
            self.send_json({"ok": True}, headers={"Set-Cookie": "winbridge_hidden=; HttpOnly; SameSite=Strict; Max-Age=0; Path=/api/"})
            return

        if path == "/api/hide":
            raw_path = body.get("path", "")
            if not isinstance(raw_path, str) or not raw_path:
                self.send_json({"error": "Select an application to hide."}, 400)
                return
            with lock:
                if not privacy_settings.get("code_hash"):
                    self.send_json({"error": "Create an access code in Settings before hiding applications."}, 400)
                    return
                key = str(Path(raw_path).expanduser().resolve())
                if key not in apps and key not in installed_apps:
                    self.send_json({"error": "Refresh the application list before hiding this file."}, 404)
                    return
                elif key in hidden_paths:
                    self.send_json({"path": key, "hidden": True})
                    return
                else:
                    updated = set(hidden_paths)
                    updated.add(key)
                    settings = dict(privacy_settings)
                    try:
                        save_privacy(updated, settings)
                    except OSError as error:
                        self.send_json({"error": f"Could not save hidden applications: {error}"}, 500)
                        return
                    hidden_paths.add(key)
            self.send_json({"path": key, "hidden": True})
            return

        if path == "/api/unhide":
            if not self.has_hidden_access():
                self.send_json({"error": "Unlock the hidden applications first."}, 401)
                return
            raw_path = body.get("path", "")
            if not isinstance(raw_path, str) or not raw_path:
                self.send_json({"error": "Select an application to show again."}, 400)
                return
            key = str(Path(raw_path).expanduser().resolve())
            with lock:
                if key not in hidden_paths:
                    self.send_json({"error": "This application is not hidden."}, 404)
                    return
                updated = set(hidden_paths)
                updated.discard(key)
                settings = dict(privacy_settings)
                try:
                    save_privacy(updated, settings)
                except OSError as error:
                    self.send_json({"error": f"Could not save hidden applications: {error}"}, 500)
                    return
                hidden_paths.remove(key)
            self.send_json({"path": key, "hidden": False})
            return

        if path == "/api/scan":
            raw_path = body.get("path", "")
            if not isinstance(raw_path, str) or not raw_path.strip():
                self.send_json({"error": "Enter a folder path."}, 400)
                return
            try:
                directory = Path(raw_path).expanduser().resolve(strict=True)
            except OSError:
                self.send_json({"error": "The folder does not exist or is not accessible."}, 400)
                return
            if not directory.is_dir():
                self.send_json({"error": "The selected path is not a folder."}, 400)
                return
            with lock:
                if directory not in roots:
                    roots.append(directory)
            added = scan_directory(directory)
            self.send_json({"added": added, "path": str(directory)})
            return

        if path == "/api/favorite":
            raw_path = body.get("path", "")
            favorite = body.get("favorite")
            if not isinstance(raw_path, str) or not isinstance(favorite, bool):
                self.send_json({"error": "Invalid favorite request."}, 400)
                return
            key = str(Path(raw_path).expanduser().resolve())
            with lock:
                if key not in apps and key not in installed_apps:
                    self.send_json({"error": "Refresh the list before changing this favorite."}, 404)
                    return
                if key in hidden_paths and not self.has_hidden_access():
                    self.send_json({"error": "Unlock hidden applications before changing this favorite."}, 403)
                    return
                updated = set(favorite_paths)
                if favorite:
                    updated.add(key)
                else:
                    updated.discard(key)
                try:
                    save_favorites(updated)
                except OSError as error:
                    self.send_json({"error": f"Could not save favorite: {error}"}, 500)
                    return
                favorite_paths.clear()
                favorite_paths.update(updated)
            self.send_json({"path": key, "favorite": favorite})
            return

        if path == "/api/stop":
            job_id = body.get("id")
            force = body.get("force", False)
            if not isinstance(job_id, str) or not isinstance(force, bool):
                self.send_json({"error": "Invalid stop request."}, 400)
                return
            with lock:
                job = next((item for item in jobs if item["id"] == job_id), None)
                if job is None:
                    self.send_json({"error": "This session is not in the launched applications list."}, 404)
                    return
                if job["path"] in hidden_paths and not self.has_hidden_access():
                    self.send_json({"error": "Unlock hidden applications before managing this session."}, 403)
                    return
                if job["state"] not in ("running", "stopping") or (force and job["state"] != "stopping"):
                    self.send_json({"error": "This application is no longer running."}, 409)
                    return
                process = job["process"]
                if process.poll() is not None:
                    self.send_json({"error": "This application has already stopped."}, 409)
                    return
            try:
                # Every managed process starts a new session, so this targets only its process group.
                os.killpg(process.pid, signal.SIGKILL if force else signal.SIGTERM)
            except ProcessLookupError:
                current_jobs()
                self.send_json({"ok": True, "state": "finished"})
                return
            except OSError as error:
                self.send_json({"error": f"Could not stop this application: {error}"}, 500)
                return
            with lock:
                job["state"] = "stopping"
                if force:
                    job["stop_forced"] = True
            self.send_json({"ok": True, "state": "stopping", "forced": force})
            return

        if path == "/api/uninstall":
            uninstall_id = body.get("id")
            if not isinstance(uninstall_id, str) or not uninstall_id.strip():
                self.send_json({"error": "Select an application to uninstall."}, 400)
                return
            entries, list_error = wine_uninstall_entries()
            if list_error:
                self.send_json({"error": list_error}, 400)
                return
            selected = next((item for item in entries if item["id"].casefold() == uninstall_id.casefold()), None)
            if selected is None:
                self.send_json({"error": "This application is no longer registered in the active Wine prefix. Refresh the list."}, 404)
                return
            wine = shutil.which("wine")
            if wine is None:
                self.send_json({"error": "Wine is not installed."}, 400)
                return
            environment = os.environ.copy()
            environment["WINEPREFIX"] = str(wine_prefix_path())
            environment["WINEDEBUG"] = "-all"
            try:
                process = subprocess.Popen(
                    [wine, "uninstaller", "--silent", "--remove", selected["id"]],
                    cwd=APP_DIR,
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    start_new_session=True,
                )
            except OSError as error:
                self.send_json({"error": f"Could not start the uninstaller: {error}"}, 500)
                return
            try:
                stdout, stderr = process.communicate(timeout=300)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.communicate(timeout=3)
                except (ProcessLookupError, subprocess.TimeoutExpired):
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.communicate()
                self.send_json({"error": f"Uninstalling {selected['name']} exceeded 5 minutes. The process was stopped; check the application's state in Wine."}, 408)
                return
            if process.returncode != 0:
                message = (stderr or stdout).strip()
                self.send_json({"error": message or f"The uninstaller exited with code {process.returncode}."}, 500)
                return
            remaining, verify_error = wine_uninstall_entries()
            if verify_error:
                self.send_json({"error": f"The command finished, but Wine could not verify the result: {verify_error}"}, 500)
                return
            if any(item["id"].casefold() == selected["id"].casefold() for item in remaining):
                self.send_json({"error": f"{selected['name']} still appears in the Wine list. The uninstaller may have opened a confirmation window."}, 500)
                return
            refresh_installed()
            self.send_json({"ok": True, "name": selected["name"]})
            return

        if path in ("/api/run", "/api/run-installed"):
            installed = path == "/api/run-installed"
            raw_path = body.get("path", "")
            if not isinstance(raw_path, str):
                self.send_json({"error": "Invalid path."}, 400)
                return
            key = str(Path(raw_path).resolve())
            with lock:
                app = (installed_apps if installed else apps).get(key)
            if app is None:
                self.send_json({"error": "Refresh the list before launching this file."}, 404)
                return
            with lock:
                concealed = key in hidden_paths
            if concealed and not self.has_hidden_access():
                self.send_json({"error": "Unlock hidden applications before launching this program."}, 403)
                return
            if installed:
                if shutil.which("wine") is None:
                    self.send_json({"error": "Wine is not installed."}, 400)
                    return
                command = ["wine", key]
                mode = "wine"
            elif app["mode"] == "unsupported":
                self.send_json({"error": "This architecture is not supported."}, 400)
                return
            else:
                command = [str(APP_DIR / "run-demo.sh"), key]
                mode = app["mode"]
            with launch_lock:
                existing = next(
                    (
                        job for job in current_jobs()
                        if job["path"] == key and job["state"] in ("running", "stopping")
                    ),
                    None,
                )
                if existing is not None:
                    self.send_json({
                        "error": f"{app['name']} is already running (PID {existing['pid']}). Check the Running page for its status and output."
                    }, 409)
                    return
                try:
                    process = subprocess.Popen(
                        command,
                        cwd=APP_DIR,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        errors="replace",
                        bufsize=1,
                        start_new_session=True,
                    )
                except OSError as error:
                    self.send_json({"error": f"Could not launch: {error}"}, 500)
                    return
                job = {
                    "id": str(process.pid),
                    "pid": process.pid,
                    "name": app["name"],
                    "path": key,
                    "mode": mode,
                    "installed": installed,
                    "state": "running",
                    "started": time.time(),
                    "exit_code": None,
                    "output": "",
                    "warning": compatibility_warning(key),
                }
                with lock:
                    jobs.append({**job, "process": process})
            threading.Thread(target=capture_job_output, args=(job["id"], process.stdout), daemon=True).start()
            self.send_json({"job": job}, 201)
            return

        if path == "/api/shutdown":
            self.send_json({"ok": True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return

        self.send_json({"error": "Not found"}, 404)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    global roots
    load_favorites()
    load_privacy()
    roots = initial_roots()
    refresh_apps()
    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    address = f"http://127.0.0.1:{server.server_port}/"
    print(f"Interface locale : {address}", flush=True)
    if os.environ.get("SUD_OPEN_BROWSER", "1") != "0":
        webbrowser.open(address)
    try:
        thread.join()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
