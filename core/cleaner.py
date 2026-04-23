"""Core cleaning logic for Dustpan."""

import os
import shutil
import subprocess
import tempfile
import ctypes
import string
from pathlib import Path
from dataclasses import dataclass, field
from typing import List, Callable, Optional

# Hide console windows for subprocess calls
SUBPROCESS_FLAGS = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0


@dataclass
class CleanTarget:
    """A category of junk to clean."""
    name: str
    description: str
    tooltip: str = ""  # Hover tooltip explaining implications
    paths: List[Path] = field(default_factory=list)
    size: int = 0
    file_count: int = 0
    enabled: bool = True
    requires_admin: bool = False
    special_clean: Optional[str] = None  # For special cleaning operations


@dataclass
class ScanResult:
    """Results from scanning for junk."""
    targets: List[CleanTarget]
    total_size: int = 0
    total_files: int = 0


def format_size(size_bytes: int | float) -> str:
    """Format bytes as human readable size."""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if abs(size_bytes) < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} PB"


def is_admin() -> bool:
    """Check if running as administrator."""
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False


def get_folder_size(path: Path) -> tuple[int, int]:
    """Get total size and file count of a folder."""
    total_size = 0
    file_count = 0

    try:
        for entry in os.scandir(path):
            try:
                if entry.is_file(follow_symlinks=False):
                    total_size += entry.stat().st_size
                    file_count += 1
                elif entry.is_dir(follow_symlinks=False):
                    sub_size, sub_count = get_folder_size(Path(entry.path))
                    total_size += sub_size
                    file_count += sub_count
            except (PermissionError, OSError):
                continue
    except (PermissionError, OSError):
        pass

    return total_size, file_count


def get_recycle_bin_info() -> tuple[int, int, List[Path]]:
    """Get recycle bin size by scanning $Recycle.Bin folders directly."""
    total_size = 0
    total_count = 0
    paths = []

    # Get current user's SID for finding their recycle bin folder
    try:
        result = subprocess.run(
            ['powershell', '-Command', '[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value'],
            capture_output=True, text=True, timeout=5, creationflags=SUBPROCESS_FLAGS
        )
        user_sid = result.stdout.strip() if result.returncode == 0 else None
    except:
        user_sid = None

    # Scan $Recycle.Bin on all drives
    import string
    for letter in string.ascii_uppercase:
        drive = f"{letter}:\\"
        if not os.path.exists(drive):
            continue

        recycle_path = Path(drive) / "$Recycle.Bin"
        if not recycle_path.exists():
            continue

        try:
            for sid_folder in recycle_path.iterdir():
                # Only scan current user's recycle bin, or all if we couldn't get SID
                if user_sid and sid_folder.name != user_sid:
                    continue

                if sid_folder.is_dir():
                    paths.append(sid_folder)
                    size, count = get_folder_size(sid_folder)
                    total_size += size
                    total_count += count
        except (PermissionError, OSError):
            continue

    return total_size, total_count, paths


class Cleaner:
    """System junk cleaner."""

    def __init__(self):
        self.cancelled = False
        self._admin = is_admin()

        # Get user paths
        self.user_home = Path.home()
        self.user_temp = Path(tempfile.gettempdir())
        self.appdata_local = Path(os.environ.get('LOCALAPPDATA', self.user_home / 'AppData' / 'Local'))
        self.appdata_roaming = Path(os.environ.get('APPDATA', self.user_home / 'AppData' / 'Roaming'))

    def cancel(self):
        """Cancel the current operation."""
        self.cancelled = True

    def scan(self, progress_callback: Optional[Callable[[str, int], None]] = None) -> ScanResult:
        """Scan for junk files and return what can be cleaned."""
        self.cancelled = False
        targets = []

        def report(msg: str):
            if progress_callback:
                progress_callback(msg, sum(t.size for t in targets))

        # Windows Temp
        report("Scanning Windows Temp...")
        targets.append(self._scan_windows_temp())
        if self.cancelled: return ScanResult(targets)

        # User Temp
        report("Scanning User Temp...")
        targets.append(self._scan_user_temp())
        if self.cancelled: return ScanResult(targets)

        # Browser Caches
        report("Scanning Chrome cache...")
        targets.append(self._scan_chrome_cache())
        if self.cancelled: return ScanResult(targets)

        report("Scanning Firefox cache...")
        targets.append(self._scan_firefox_cache())
        if self.cancelled: return ScanResult(targets)

        report("Scanning Edge cache...")
        targets.append(self._scan_edge_cache())
        if self.cancelled: return ScanResult(targets)

        # Windows caches
        report("Scanning thumbnail cache...")
        targets.append(self._scan_thumbnail_cache())
        if self.cancelled: return ScanResult(targets)

        report("Scanning Windows Update cache...")
        targets.append(self._scan_windows_update())
        if self.cancelled: return ScanResult(targets)

        report("Scanning Prefetch...")
        targets.append(self._scan_prefetch())
        if self.cancelled: return ScanResult(targets)

        # Recycle Bin
        report("Scanning Recycle Bin...")
        targets.append(self._scan_recycle_bin())
        if self.cancelled: return ScanResult(targets)

        # Windows logs
        report("Scanning Windows logs...")
        targets.append(self._scan_windows_logs())
        if self.cancelled: return ScanResult(targets)

        # Memory dumps
        report("Scanning memory dumps...")
        targets.append(self._scan_memory_dumps())
        if self.cancelled: return ScanResult(targets)

        # Windows Error Reporting
        report("Scanning error reports...")
        targets.append(self._scan_error_reports())
        if self.cancelled: return ScanResult(targets)

        # Delivery Optimization
        report("Scanning delivery optimization...")
        targets.append(self._scan_delivery_optimization())
        if self.cancelled: return ScanResult(targets)

        # Font cache
        report("Scanning font cache...")
        targets.append(self._scan_font_cache())
        if self.cancelled: return ScanResult(targets)

        # Discord
        report("Scanning Discord cache...")
        targets.append(self._scan_discord())
        if self.cancelled: return ScanResult(targets)

        # Spotify
        report("Scanning Spotify cache...")
        targets.append(self._scan_spotify())
        if self.cancelled: return ScanResult(targets)

        # Teams
        report("Scanning Teams cache...")
        targets.append(self._scan_teams())
        if self.cancelled: return ScanResult(targets)

        # Steam
        report("Scanning Steam cache...")
        targets.append(self._scan_steam())
        if self.cancelled: return ScanResult(targets)

        # VSCode
        report("Scanning VSCode cache...")
        targets.append(self._scan_vscode())
        if self.cancelled: return ScanResult(targets)

        # NVIDIA/AMD shader cache
        report("Scanning GPU shader cache...")
        targets.append(self._scan_gpu_cache())
        if self.cancelled: return ScanResult(targets)

        # Calculate totals
        total_size = sum(t.size for t in targets)
        total_files = sum(t.file_count for t in targets)

        report("Scan complete")

        return ScanResult(targets=targets, total_size=total_size, total_files=total_files)

    def _scan_windows_temp(self) -> CleanTarget:
        """Scan Windows temp folder."""
        target = CleanTarget(
            name="Windows Temp",
            description="Temporary files in C:\\Windows\\Temp",
            tooltip="Totally safe. These are meant to be temporary - programs recreate what they need.",
            requires_admin=True
        )

        win_temp = Path("C:/Windows/Temp")
        if win_temp.exists():
            target.paths.append(win_temp)
            target.size, target.file_count = get_folder_size(win_temp)

        return target

    def _scan_user_temp(self) -> CleanTarget:
        """Scan user temp folder."""
        target = CleanTarget(
            name="User Temp",
            description=f"Your temporary files in {self.user_temp}",
            tooltip="Totally safe. Installers, extractors, and apps dump stuff here and forget about it."
        )

        if self.user_temp.exists():
            target.paths.append(self.user_temp)
            target.size, target.file_count = get_folder_size(self.user_temp)

        return target

    def _scan_chrome_cache(self) -> CleanTarget:
        """Scan Chrome browser cache."""
        target = CleanTarget(
            name="Chrome Cache",
            description="Google Chrome browser cache and cookies",
            tooltip="Safe. Websites just load fresh instead of from cache. Might need to re-login to some sites."
        )

        chrome_paths = [
            self.appdata_local / "Google" / "Chrome" / "User Data" / "Default" / "Cache",
            self.appdata_local / "Google" / "Chrome" / "User Data" / "Default" / "Code Cache",
            self.appdata_local / "Google" / "Chrome" / "User Data" / "Default" / "GPUCache",
            self.appdata_local / "Google" / "Chrome" / "User Data" / "ShaderCache",
        ]

        for path in chrome_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def _scan_firefox_cache(self) -> CleanTarget:
        """Scan Firefox browser cache."""
        target = CleanTarget(
            name="Firefox Cache",
            description="Mozilla Firefox browser cache",
            tooltip="Safe. Websites just load fresh instead of from cache."
        )

        firefox_profiles = self.appdata_local / "Mozilla" / "Firefox" / "Profiles"
        if firefox_profiles.exists():
            try:
                for profile in firefox_profiles.iterdir():
                    if profile.is_dir():
                        cache_path = profile / "cache2"
                        if cache_path.exists():
                            target.paths.append(cache_path)
                            size, count = get_folder_size(cache_path)
                            target.size += size
                            target.file_count += count
            except (PermissionError, OSError):
                pass

        return target

    def _scan_edge_cache(self) -> CleanTarget:
        """Scan Microsoft Edge browser cache."""
        target = CleanTarget(
            name="Edge Cache",
            description="Microsoft Edge browser cache",
            tooltip="Safe. Websites just load fresh instead of from cache."
        )

        edge_paths = [
            self.appdata_local / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache",
            self.appdata_local / "Microsoft" / "Edge" / "User Data" / "Default" / "Code Cache",
            self.appdata_local / "Microsoft" / "Edge" / "User Data" / "Default" / "GPUCache",
        ]

        for path in edge_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def _scan_thumbnail_cache(self) -> CleanTarget:
        """Scan Windows thumbnail cache."""
        target = CleanTarget(
            name="Thumbnail Cache",
            description="Windows Explorer thumbnail database",
            tooltip="Safe. Windows rebuilds thumbnails as you browse folders. Brief delay first time viewing images."
        )

        explorer_path = self.appdata_local / "Microsoft" / "Windows" / "Explorer"
        if explorer_path.exists():
            try:
                for f in explorer_path.iterdir():
                    if f.name.startswith("thumbcache") or f.name.startswith("iconcache"):
                        target.paths.append(f)
                        try:
                            target.size += f.stat().st_size
                            target.file_count += 1
                        except (PermissionError, OSError):
                            pass
            except (PermissionError, OSError):
                pass

        return target

    def _scan_windows_update(self) -> CleanTarget:
        """Scan Windows Update download cache."""
        target = CleanTarget(
            name="Windows Update Cache",
            description="Downloaded Windows updates (requires admin)",
            tooltip="Safe. These are already-installed updates. Windows re-downloads if ever needed again.",
            requires_admin=True
        )

        update_path = Path("C:/Windows/SoftwareDistribution/Download")
        if update_path.exists():
            target.paths.append(update_path)
            target.size, target.file_count = get_folder_size(update_path)

        return target

    def _scan_prefetch(self) -> CleanTarget:
        """Scan Windows Prefetch folder."""
        target = CleanTarget(
            name="Prefetch",
            description="Windows application prefetch data (requires admin)",
            tooltip="Safe but... first ~10 app launches may be slightly slower. Windows relearns your usage patterns within a day.",
            requires_admin=True
        )

        prefetch_path = Path("C:/Windows/Prefetch")
        if prefetch_path.exists():
            target.paths.append(prefetch_path)
            target.size, target.file_count = get_folder_size(prefetch_path)

        return target

    def _scan_recycle_bin(self) -> CleanTarget:
        """Scan Recycle Bin."""
        target = CleanTarget(
            name="Recycle Bin",
            description="Deleted files in Recycle Bin",
            tooltip="This is stuff you already deleted. Clearing it just makes it permanent.",
            special_clean="recycle_bin"
        )

        target.size, target.file_count, target.paths = get_recycle_bin_info()

        return target

    def _scan_windows_logs(self) -> CleanTarget:
        """Scan Windows log files."""
        target = CleanTarget(
            name="Windows Logs",
            description="System log files",
            tooltip="Safe. Diagnostic logs for troubleshooting. Only useful if you're actively debugging an issue.",
            requires_admin=True
        )

        log_paths = [
            Path("C:/Windows/Logs"),
            Path("C:/Windows/Panther"),
        ]

        for path in log_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def _scan_memory_dumps(self) -> CleanTarget:
        """Scan memory dump files."""
        target = CleanTarget(
            name="Memory Dumps",
            description="Crash dump files",
            tooltip="Safe. Crash dumps for debugging BSODs. Unless you're sending these to Microsoft, you don't need them.",
            requires_admin=True
        )

        # System dumps
        dump_paths = [
            Path("C:/Windows/MEMORY.DMP"),
            Path("C:/Windows/Minidump"),
        ]

        for path in dump_paths:
            if path.exists():
                target.paths.append(path)
                if path.is_file():
                    try:
                        target.size += path.stat().st_size
                        target.file_count += 1
                    except (PermissionError, OSError):
                        pass
                else:
                    size, count = get_folder_size(path)
                    target.size += size
                    target.file_count += count

        # User crash dumps
        crash_dumps = self.appdata_local / "CrashDumps"
        if crash_dumps.exists():
            target.paths.append(crash_dumps)
            size, count = get_folder_size(crash_dumps)
            target.size += size
            target.file_count += count

        return target

    def _scan_error_reports(self) -> CleanTarget:
        """Scan Windows Error Reporting files."""
        target = CleanTarget(
            name="Error Reports",
            description="Windows crash and error reports",
            tooltip="Safe. Crash reports Windows was gonna phone home with. You don't need these."
        )

        wer_paths = [
            Path("C:/ProgramData/Microsoft/Windows/WER"),
            self.appdata_local / "Microsoft" / "Windows" / "WER",
        ]

        for path in wer_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def _scan_delivery_optimization(self) -> CleanTarget:
        """Scan Windows Delivery Optimization cache."""
        target = CleanTarget(
            name="Delivery Optimization",
            description="Windows Update peer-to-peer sharing cache",
            tooltip="Safe. Cache for sharing Windows Updates with other PCs on your network. Updates just download normally instead.",
            requires_admin=True
        )

        do_path = Path("C:/Windows/ServiceProfiles/NetworkService/AppData/Local/Microsoft/Windows/DeliveryOptimization/Cache")
        if do_path.exists():
            target.paths.append(do_path)
            target.size, target.file_count = get_folder_size(do_path)

        return target

    def _scan_font_cache(self) -> CleanTarget:
        """Scan Windows font cache."""
        target = CleanTarget(
            name="Font Cache",
            description="Windows font cache files",
            tooltip="Safe. Windows rebuilds this. Can actually FIX weird font rendering issues."
        )

        font_cache = self.appdata_local / "Microsoft" / "FontCache"
        if font_cache.exists():
            target.paths.append(font_cache)
            target.size, target.file_count = get_folder_size(font_cache)

        return target

    def _scan_discord(self) -> CleanTarget:
        """Scan Discord cache."""
        target = CleanTarget(
            name="Discord Cache",
            description="Discord cached images and data",
            tooltip="Safe. Cached images, avatars, emojis. Discord re-downloads as you scroll through channels."
        )

        discord_paths = [
            self.appdata_roaming / "discord" / "Cache",
            self.appdata_roaming / "discord" / "Code Cache",
            self.appdata_roaming / "discord" / "GPUCache",
        ]

        for path in discord_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def _scan_spotify(self) -> CleanTarget:
        """Scan Spotify cache."""
        target = CleanTarget(
            name="Spotify Cache",
            description="Spotify offline cache and data",
            tooltip="Mostly safe BUT if you have offline playlists downloaded, they'll need to re-download."
        )

        spotify_paths = [
            self.appdata_local / "Spotify" / "Data",
            self.appdata_local / "Spotify" / "Storage",
        ]

        for path in spotify_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def _scan_teams(self) -> CleanTarget:
        """Scan Microsoft Teams cache."""
        target = CleanTarget(
            name="Teams Cache",
            description="Microsoft Teams cached data (notorious space hog)",
            tooltip="Safe. Teams is an Electron app that caches EVERYTHING. It rebuilds. This is often the biggest win."
        )

        teams_paths = [
            self.appdata_roaming / "Microsoft" / "Teams" / "Cache",
            self.appdata_roaming / "Microsoft" / "Teams" / "blob_storage",
            self.appdata_roaming / "Microsoft" / "Teams" / "databases",
            self.appdata_roaming / "Microsoft" / "Teams" / "GPUCache",
            self.appdata_roaming / "Microsoft" / "Teams" / "IndexedDB",
            self.appdata_roaming / "Microsoft" / "Teams" / "Local Storage",
            self.appdata_roaming / "Microsoft" / "Teams" / "tmp",
        ]

        for path in teams_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def _scan_steam(self) -> CleanTarget:
        """Scan Steam cache."""
        target = CleanTarget(
            name="Steam Cache",
            description="Steam browser and shader cache",
            tooltip="Safe. Steam's built-in browser cache. Your games and saves are completely untouched."
        )

        steam_paths = [
            self.appdata_local / "Steam" / "htmlcache",
            Path("C:/Program Files (x86)/Steam/appcache"),
        ]

        for path in steam_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def _scan_vscode(self) -> CleanTarget:
        """Scan VSCode cache and logs."""
        target = CleanTarget(
            name="VSCode Cache",
            description="Visual Studio Code cache and logs",
            tooltip="Safe. Cached extension data and old logs. Your settings, extensions, and workspaces stay intact."
        )

        vscode_paths = [
            self.appdata_roaming / "Code" / "Cache",
            self.appdata_roaming / "Code" / "CachedData",
            self.appdata_roaming / "Code" / "CachedExtensions",
            self.appdata_roaming / "Code" / "CachedExtensionVSIXs",
            self.appdata_roaming / "Code" / "Code Cache",
            self.appdata_roaming / "Code" / "GPUCache",
            self.appdata_roaming / "Code" / "logs",
        ]

        for path in vscode_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def _scan_gpu_cache(self) -> CleanTarget:
        """Scan NVIDIA and AMD shader caches."""
        target = CleanTarget(
            name="GPU Shader Cache",
            description="NVIDIA and AMD compiled shader cache",
            tooltip="Safe but... first game session after clearing may have brief stutters as shaders recompile. One-time cost, then it rebuilds. Can fix graphical glitches."
        )

        gpu_paths = [
            # NVIDIA
            self.appdata_local / "NVIDIA" / "DXCache",
            self.appdata_local / "NVIDIA" / "GLCache",
            # AMD
            self.appdata_local / "AMD" / "DXCache",
            self.appdata_local / "AMD" / "GLCache",
            # DirectX shader cache
            self.appdata_local / "D3DSCache",
        ]

        for path in gpu_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def clean(self, targets: List[CleanTarget],
              progress_callback: Optional[Callable[[str, int, int], None]] = None) -> tuple[int, int, List[str]]:
        """
        Clean the specified targets.
        Returns (bytes_cleaned, files_cleaned, errors).
        """
        self.cancelled = False
        total_cleaned = 0
        files_cleaned = 0
        errors = []

        enabled_targets = [t for t in targets if t.enabled and (t.size > 0 or t.special_clean)]

        for i, target in enumerate(enabled_targets):
            if self.cancelled:
                break

            if progress_callback:
                progress_callback(f"Cleaning {target.name}...", i, len(enabled_targets))

            # Skip admin-required targets if not admin
            if target.requires_admin and not self._admin:
                errors.append(f"{target.name}: Requires administrator privileges")
                continue

            # Handle special clean operations
            if target.special_clean == "recycle_bin":
                try:
                    cleaned = self._empty_recycle_bin()
                    total_cleaned += target.size
                    files_cleaned += target.file_count
                except Exception as e:
                    errors.append(f"{target.name}: {str(e)}")
                continue

            # Clean regular paths
            for path in target.paths:
                if self.cancelled:
                    break

                try:
                    cleaned, count = self._clean_path(path)
                    total_cleaned += cleaned
                    files_cleaned += count
                except Exception as e:
                    errors.append(f"{path}: {str(e)}")

        # Flush DNS cache at the end
        if not self.cancelled:
            try:
                subprocess.run(['ipconfig', '/flushdns'], capture_output=True, timeout=10, creationflags=SUBPROCESS_FLAGS)
            except:
                pass

        return total_cleaned, files_cleaned, errors

    def _clean_path(self, path: Path) -> tuple[int, int]:
        """Clean a single path, returning bytes and files cleaned."""
        cleaned = 0
        count = 0

        if not path.exists():
            return 0, 0

        if path.is_file():
            try:
                size = path.stat().st_size
                path.unlink()
                return size, 1
            except (PermissionError, OSError):
                return 0, 0

        # It's a directory - clean contents but keep the directory
        try:
            for entry in os.scandir(path):
                if self.cancelled:
                    break
                try:
                    if entry.is_file(follow_symlinks=False):
                        size = entry.stat().st_size
                        os.unlink(entry.path)
                        cleaned += size
                        count += 1
                    elif entry.is_dir(follow_symlinks=False):
                        sub_cleaned, sub_count = self._clean_directory(Path(entry.path))
                        cleaned += sub_cleaned
                        count += sub_count
                except (PermissionError, OSError):
                    continue
        except (PermissionError, OSError):
            pass

        return cleaned, count

    def _clean_directory(self, path: Path) -> tuple[int, int]:
        """Recursively clean and remove a directory."""
        cleaned = 0
        count = 0

        try:
            for entry in os.scandir(path):
                if self.cancelled:
                    break
                try:
                    if entry.is_file(follow_symlinks=False):
                        size = entry.stat().st_size
                        os.unlink(entry.path)
                        cleaned += size
                        count += 1
                    elif entry.is_dir(follow_symlinks=False):
                        sub_cleaned, sub_count = self._clean_directory(Path(entry.path))
                        cleaned += sub_cleaned
                        count += sub_count
                except (PermissionError, OSError):
                    continue

            # Try to remove the directory itself
            try:
                path.rmdir()
            except (PermissionError, OSError):
                pass

        except (PermissionError, OSError):
            pass

        return cleaned, count

    def _empty_recycle_bin(self) -> bool:
        """Empty the Recycle Bin."""
        try:
            # Use PowerShell to empty recycle bin silently
            subprocess.run(
                ['powershell', '-Command', 'Clear-RecycleBin -Force -ErrorAction SilentlyContinue'],
                capture_output=True, timeout=30, creationflags=SUBPROCESS_FLAGS
            )
            return True
        except:
            # Fallback to shell API
            try:
                ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 0x0007)
                return True
            except:
                return False
