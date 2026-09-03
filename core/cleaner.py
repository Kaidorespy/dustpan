"""Core cleaning logic for Dustpan."""

import os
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


RUNNING_APP_PROCS = {
    'chrome.exe': 'Chrome',
    'msedge.exe': 'Edge',
    'firefox.exe': 'Firefox',
    'brave.exe': 'Brave',
    'discord.exe': 'Discord',
    'spotify.exe': 'Spotify',
    'ms-teams.exe': 'Teams',
    'teams.exe': 'Teams',
    'slack.exe': 'Slack',
    'steam.exe': 'Steam',
    'code.exe': 'VSCode',
}


def get_running_apps() -> List[str]:
    """Names of cache-holding apps currently running (their caches will be partially locked)."""
    try:
        result = subprocess.run(
            ['tasklist', '/FO', 'CSV', '/NH'],
            capture_output=True, text=True, timeout=10, creationflags=SUBPROCESS_FLAGS
        )
        output = result.stdout.lower()
    except Exception:
        return []

    found = {label for proc, label in RUNNING_APP_PROCS.items() if f'"{proc}"' in output}
    return sorted(found)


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

        scanners = [
            ("Scanning Windows Temp...", self._scan_windows_temp),
            ("Scanning User Temp...", self._scan_user_temp),
            ("Scanning Chrome cache...", self._scan_chrome_cache),
            ("Scanning Firefox cache...", self._scan_firefox_cache),
            ("Scanning Edge cache...", self._scan_edge_cache),
            ("Scanning Brave cache...", self._scan_brave_cache),
            ("Scanning thumbnail cache...", self._scan_thumbnail_cache),
            ("Scanning Windows Update cache...", self._scan_windows_update),
            ("Scanning Prefetch...", self._scan_prefetch),
            ("Scanning Recycle Bin...", self._scan_recycle_bin),
            ("Scanning Windows logs...", self._scan_windows_logs),
            ("Scanning memory dumps...", self._scan_memory_dumps),
            ("Scanning error reports...", self._scan_error_reports),
            ("Scanning delivery optimization...", self._scan_delivery_optimization),
            ("Scanning font cache...", self._scan_font_cache),
            ("Scanning Discord cache...", self._scan_discord),
            ("Scanning Spotify cache...", self._scan_spotify),
            ("Scanning Teams cache...", self._scan_teams),
            ("Scanning Slack cache...", self._scan_slack),
            ("Scanning Steam cache...", self._scan_steam),
            ("Scanning VSCode cache...", self._scan_vscode),
            ("Scanning dev package caches...", self._scan_dev_caches),
            ("Scanning GPU shader cache...", self._scan_gpu_cache),
        ]

        for msg, scanner in scanners:
            report(msg)
            # One broken category must never kill the whole scan
            try:
                targets.append(scanner())
            except Exception:
                pass
            if self.cancelled:
                return ScanResult(targets)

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

    def _chromium_cache_paths(self, user_data: Path) -> List[Path]:
        """Cache paths across all profiles of a Chromium-based browser."""
        paths = []
        if not user_data.exists():
            return paths

        try:
            profiles = [p for p in user_data.iterdir()
                        if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile "))]
        except (PermissionError, OSError):
            return paths

        for profile in profiles:
            for sub in ("Cache", "Code Cache", "GPUCache"):
                cache = profile / sub
                if cache.exists():
                    paths.append(cache)

        shader = user_data / "ShaderCache"
        if shader.exists():
            paths.append(shader)

        return paths

    def _scan_chrome_cache(self) -> CleanTarget:
        """Scan Chrome browser cache."""
        target = CleanTarget(
            name="Chrome Cache",
            description="Google Chrome browser cache (all profiles)",
            tooltip="Safe. Websites just load fresh instead of from cache. Might need to re-login to some sites."
        )

        for path in self._chromium_cache_paths(self.appdata_local / "Google" / "Chrome" / "User Data"):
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
            description="Microsoft Edge browser cache (all profiles)",
            tooltip="Safe. Websites just load fresh instead of from cache."
        )

        for path in self._chromium_cache_paths(self.appdata_local / "Microsoft" / "Edge" / "User Data"):
            target.paths.append(path)
            size, count = get_folder_size(path)
            target.size += size
            target.file_count += count

        return target

    def _scan_brave_cache(self) -> CleanTarget:
        """Scan Brave browser cache."""
        target = CleanTarget(
            name="Brave Cache",
            description="Brave browser cache (all profiles)",
            tooltip="Safe. Websites just load fresh instead of from cache."
        )

        for path in self._chromium_cache_paths(self.appdata_local / "BraveSoftware" / "Brave-Browser" / "User Data"):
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
        try:
            # exists() itself raises PermissionError here when not elevated
            if do_path.exists():
                target.paths.append(do_path)
                target.size, target.file_count = get_folder_size(do_path)
        except OSError:
            pass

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

        # New Teams (2024+) is a WebView2 app under Packages
        new_teams = (self.appdata_local / "Packages" / "MSTeams_8wekyb3d8bbwe" /
                     "LocalCache" / "Microsoft" / "MSTeams" / "EBWebView" / "Default")

        teams_paths = [
            new_teams / "Cache",
            new_teams / "Code Cache",
            new_teams / "GPUCache",
            # Classic Teams (retired, but clean it up if still present)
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

    def _scan_slack(self) -> CleanTarget:
        """Scan Slack cache."""
        target = CleanTarget(
            name="Slack Cache",
            description="Slack cached images and data",
            tooltip="Safe. Another Electron cache hog. Slack re-downloads what it needs as you use it."
        )

        slack_paths = [
            self.appdata_roaming / "Slack" / "Cache",
            self.appdata_roaming / "Slack" / "Code Cache",
            self.appdata_roaming / "Slack" / "GPUCache",
            self.appdata_roaming / "Slack" / "Service Worker" / "CacheStorage",
        ]

        for path in slack_paths:
            if path.exists():
                target.paths.append(path)
                size, count = get_folder_size(path)
                target.size += size
                target.file_count += count

        return target

    def _scan_dev_caches(self) -> CleanTarget:
        """Scan package manager download caches."""
        target = CleanTarget(
            name="Dev Package Caches",
            description="npm, pip, yarn, NuGet download caches",
            tooltip="Safe. Package managers re-download on demand. Your installed projects are untouched - only the next install of an uncached package is slower."
        )

        dev_paths = [
            self.appdata_local / "npm-cache",
            self.appdata_roaming / "npm-cache",
            self.appdata_local / "pip" / "cache",
            self.appdata_local / "Yarn" / "Cache",
            self.appdata_local / "NuGet" / "v3-cache",
            self.appdata_local / "NuGet" / "plugins-cache",
        ]

        for path in dev_paths:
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
              progress_callback: Optional[Callable[[str, int, int], None]] = None) -> tuple[int, int, int, List[str]]:
        """
        Clean the specified targets.
        Returns (bytes_cleaned, files_cleaned, files_skipped, errors).
        """
        self.cancelled = False
        total_cleaned = 0
        files_cleaned = 0
        files_skipped = 0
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
                    cleaned, count, skipped = self._clean_path(path)
                    total_cleaned += cleaned
                    files_cleaned += count
                    files_skipped += skipped
                except Exception as e:
                    errors.append(f"{path}: {str(e)}")

        # Flush DNS cache at the end
        if not self.cancelled:
            try:
                subprocess.run(['ipconfig', '/flushdns'], capture_output=True, timeout=10, creationflags=SUBPROCESS_FLAGS)
            except:
                pass

        return total_cleaned, files_cleaned, files_skipped, errors

    def _clean_path(self, path: Path) -> tuple[int, int, int]:
        """Clean a single path, returning (bytes cleaned, files cleaned, files skipped)."""
        cleaned = 0
        count = 0
        skipped = 0

        if not path.exists():
            return 0, 0, 0

        if path.is_file():
            try:
                size = path.stat().st_size
                path.unlink()
                return size, 1, 0
            except (PermissionError, OSError):
                return 0, 0, 1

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
                        sub_cleaned, sub_count, sub_skipped = self._clean_directory(Path(entry.path))
                        cleaned += sub_cleaned
                        count += sub_count
                        skipped += sub_skipped
                except (PermissionError, OSError):
                    skipped += 1
                    continue
        except (PermissionError, OSError):
            pass

        return cleaned, count, skipped

    def _clean_directory(self, path: Path) -> tuple[int, int, int]:
        """Recursively clean and remove a directory."""
        cleaned = 0
        count = 0
        skipped = 0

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
                        sub_cleaned, sub_count, sub_skipped = self._clean_directory(Path(entry.path))
                        cleaned += sub_cleaned
                        count += sub_count
                        skipped += sub_skipped
                except (PermissionError, OSError):
                    skipped += 1
                    continue

            # Try to remove the directory itself
            try:
                path.rmdir()
            except (PermissionError, OSError):
                pass

        except (PermissionError, OSError):
            pass

        return cleaned, count, skipped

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
