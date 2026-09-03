"""Main application window for Dustpan."""

import customtkinter as ctk
from tkinter import messagebox
import threading
import json
import os
from pathlib import Path
from typing import Callable, Optional, List

from core.cleaner import Cleaner, CleanTarget, ScanResult, format_size, get_running_apps
from ui.tooltip import Tooltip

SETTINGS_FILE = Path(os.environ.get('LOCALAPPDATA', Path.home())) / 'Dustpan' / 'settings.json'


def load_disabled_categories() -> set:
    """Load the set of category names the user unchecked last time."""
    try:
        return set(json.loads(SETTINGS_FILE.read_text())['disabled'])
    except Exception:
        return set()


def save_disabled_categories(names: set):
    """Persist unchecked category names."""
    try:
        SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
        SETTINGS_FILE.write_text(json.dumps({'disabled': sorted(names)}))
    except OSError:
        pass


class TargetRow(ctk.CTkFrame):
    """A single row showing a cleanup target."""

    def __init__(self, parent, target: CleanTarget,
                 on_toggle: Optional[Callable[[CleanTarget], None]] = None, **kwargs):
        super().__init__(parent, **kwargs)
        self.target = target
        self.on_toggle = on_toggle

        self.configure(fg_color="transparent")

        # Checkbox
        self.enabled_var = ctk.BooleanVar(value=target.enabled and target.size > 0)
        self.checkbox = ctk.CTkCheckBox(
            self,
            text="",
            variable=self.enabled_var,
            width=24,
            command=self._on_toggle
        )
        self.checkbox.grid(row=0, column=0, padx=(10, 5), pady=8)

        # Disable if no files found
        if target.size == 0:
            self.checkbox.configure(state='disabled')
            self.enabled_var.set(False)

        # Name and description frame
        self.info_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.info_frame.grid(row=0, column=1, sticky='w', padx=5, pady=8)

        name_text = target.name

        self.name_label = ctk.CTkLabel(
            self.info_frame,
            text=name_text,
            font=ctk.CTkFont(size=13, weight="bold"),
            anchor='w'
        )
        self.name_label.pack(anchor='w')

        self.desc_label = ctk.CTkLabel(
            self.info_frame,
            text=target.description,
            font=ctk.CTkFont(size=11),
            text_color='gray',
            anchor='w'
        )
        self.desc_label.pack(anchor='w')

        # Size
        size_text = format_size(target.size) if target.size > 0 else "—"
        self.size_label = ctk.CTkLabel(
            self,
            text=size_text,
            font=ctk.CTkFont(size=13, weight="bold"),
            width=80,
            anchor='e'
        )
        self.size_label.grid(row=0, column=2, padx=(5, 10), pady=8, sticky='e')

        # File count
        count_text = f"{target.file_count:,} files" if target.file_count > 0 else ""
        self.count_label = ctk.CTkLabel(
            self,
            text=count_text,
            font=ctk.CTkFont(size=11),
            text_color='gray',
            width=80,
            anchor='e'
        )
        self.count_label.grid(row=0, column=3, padx=(5, 10), pady=8, sticky='e')

        # Info icon with tooltip
        if target.tooltip:
            self.info_label = ctk.CTkLabel(
                self,
                text="ⓘ",
                font=ctk.CTkFont(size=14),
                text_color='#00d4aa',
                width=20,
                cursor="hand2"
            )
            self.info_label.grid(row=0, column=4, padx=(0, 10), pady=8)
            Tooltip(self.info_label, target.tooltip)

        # Configure grid
        self.grid_columnconfigure(1, weight=1)

    def _on_toggle(self):
        """Handle checkbox toggle."""
        self.target.enabled = self.enabled_var.get()
        if self.on_toggle:
            self.on_toggle(self.target)

    def set_cleaned(self):
        """Mark this target as cleaned."""
        self.size_label.configure(text="✓", text_color="#00d4aa")
        self.count_label.configure(text="Cleaned")
        self.checkbox.configure(state='disabled')
        self.enabled_var.set(False)


class DustpanApp(ctk.CTk):
    """Main application window."""

    def __init__(self):
        super().__init__()

        self.title("Dustpan")
        self.geometry("600x700")
        self.minsize(500, 500)

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.cleaner = Cleaner()
        self.scan_result: Optional[ScanResult] = None
        self.target_rows: List[TargetRow] = []
        self._thread: Optional[threading.Thread] = None
        self.disabled_categories = load_disabled_categories()

        self._build_ui()

    def _build_ui(self):
        """Build the UI components."""
        # Header
        self.header_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.header_frame.pack(fill='x', padx=20, pady=(20, 10))

        self.title_label = ctk.CTkLabel(
            self.header_frame,
            text="🧹 Dustpan",
            font=ctk.CTkFont(size=28, weight="bold")
        )
        self.title_label.pack(side='left')

        # Admin badge (app auto-elevates, so this should always show)
        self.admin_badge = ctk.CTkLabel(
            self.header_frame,
            text="ADMIN",
            font=ctk.CTkFont(size=10, weight="bold"),
            fg_color="#00d4aa",
            text_color="black",
            corner_radius=4,
            padx=6,
            pady=2
        )
        self.admin_badge.pack(side='left', padx=(10, 0))

        # Subtitle
        self.subtitle = ctk.CTkLabel(
            self,
            text="System cleaner. No nags. No subscriptions. Just clean.",
            font=ctk.CTkFont(size=12),
            text_color='gray'
        )
        self.subtitle.pack(anchor='w', padx=20)

        # Stats bar
        self.stats_frame = ctk.CTkFrame(self)
        self.stats_frame.pack(fill='x', padx=20, pady=(15, 10))

        self.stats_label = ctk.CTkLabel(
            self.stats_frame,
            text="Click Scan to find junk files",
            font=ctk.CTkFont(size=14)
        )
        self.stats_label.pack(side='left', padx=15, pady=12)

        self.total_label = ctk.CTkLabel(
            self.stats_frame,
            text="",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color="#00d4aa"
        )
        self.total_label.pack(side='right', padx=15, pady=12)

        # Scrollable target list
        self.list_frame = ctk.CTkScrollableFrame(self)
        self.list_frame.pack(fill='both', expand=True, padx=20, pady=10)

        # Initial placeholder
        self.placeholder = ctk.CTkLabel(
            self.list_frame,
            text="Ready to scan...",
            font=ctk.CTkFont(size=14),
            text_color='gray'
        )
        self.placeholder.pack(pady=50)

        # Progress bar (hidden initially)
        self.progress_frame = ctk.CTkFrame(self)
        self.progress_label = ctk.CTkLabel(
            self.progress_frame,
            text="Scanning...",
            font=ctk.CTkFont(size=12)
        )
        self.progress_label.pack(side='left', padx=15, pady=10)
        self.progress_bar = ctk.CTkProgressBar(self.progress_frame, mode='indeterminate')
        self.progress_bar.pack(side='left', fill='x', expand=True, padx=(0, 15), pady=10)

        # Bottom buttons
        self.button_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.button_frame.pack(fill='x', padx=20, pady=(10, 20))

        self.scan_btn = ctk.CTkButton(
            self.button_frame,
            text="Scan",
            font=ctk.CTkFont(size=14, weight="bold"),
            height=45,
            command=self._start_scan
        )
        self.scan_btn.pack(side='left', padx=(0, 10))

        self.clean_btn = ctk.CTkButton(
            self.button_frame,
            text="Clean Selected",
            font=ctk.CTkFont(size=14, weight="bold"),
            height=45,
            fg_color="#00d4aa",
            hover_color="#00b894",
            text_color="black",
            state='disabled',
            command=self._start_clean
        )
        self.clean_btn.pack(side='left', fill='x', expand=True)

        self.select_frame = ctk.CTkFrame(self.button_frame, fg_color="transparent")
        self.select_frame.pack(side='right')

        self.select_all_btn = ctk.CTkButton(
            self.select_frame,
            text="All",
            width=50,
            height=30,
            font=ctk.CTkFont(size=11),
            fg_color="transparent",
            border_width=1,
            command=self._select_all
        )
        self.select_all_btn.pack(side='left', padx=2)

        self.select_none_btn = ctk.CTkButton(
            self.select_frame,
            text="None",
            width=50,
            height=30,
            font=ctk.CTkFont(size=11),
            fg_color="transparent",
            border_width=1,
            command=self._select_none
        )
        self.select_none_btn.pack(side='left', padx=2)

    def _start_scan(self):
        """Start scanning for junk."""
        self.scan_btn.configure(state='disabled')
        self.clean_btn.configure(state='disabled')

        # Show progress
        self.progress_frame.pack(fill='x', padx=20, pady=(0, 10), before=self.button_frame)
        self.progress_bar.start()

        # Clear old results
        for widget in self.list_frame.winfo_children():
            widget.destroy()
        self.target_rows.clear()

        self.stats_label.configure(text="Scanning...")
        self.total_label.configure(text="")

        # Start scan thread
        self._thread = threading.Thread(target=self._do_scan, daemon=True)
        self._thread.start()

    def _do_scan(self):
        """Perform the scan in background."""
        def progress(msg: str, total: int):
            self.after(0, lambda: self._update_scan_progress(msg, total))

        result = self.cleaner.scan(progress_callback=progress)
        self.after(0, lambda: self._scan_complete(result))

    def _update_scan_progress(self, msg: str, total: int):
        """Update scan progress display."""
        self.progress_label.configure(text=msg)
        self.total_label.configure(text=format_size(total))

    def _scan_complete(self, result: ScanResult):
        """Handle scan completion."""
        self.scan_result = result

        self.progress_bar.stop()
        self.progress_frame.pack_forget()
        self.scan_btn.configure(state='normal')

        # Update stats
        self.stats_label.configure(text=f"Found {result.total_files:,} files to clean")
        self.total_label.configure(text=format_size(result.total_size))

        # Build target list, biggest wins first
        for target in sorted(result.targets, key=lambda t: t.size, reverse=True):
            if target.name in self.disabled_categories:
                target.enabled = False

            row = TargetRow(self.list_frame, target, on_toggle=self._on_row_toggle)
            row.pack(fill='x', pady=2)
            self.target_rows.append(row)

            # Add separator
            sep = ctk.CTkFrame(self.list_frame, height=1, fg_color='gray25')
            sep.pack(fill='x', padx=10)

        # Enable clean button if there's something to clean
        if result.total_size > 0:
            self.clean_btn.configure(state='normal')

    def _on_row_toggle(self, target: CleanTarget):
        """Remember the user's choice for next run."""
        if target.enabled:
            self.disabled_categories.discard(target.name)
        else:
            self.disabled_categories.add(target.name)
        save_disabled_categories(self.disabled_categories)

    def _select_all(self):
        """Select all available targets."""
        for row in self.target_rows:
            if row.target.size > 0:
                row.enabled_var.set(True)
                row.target.enabled = True
                self.disabled_categories.discard(row.target.name)
        save_disabled_categories(self.disabled_categories)

    def _select_none(self):
        """Deselect all targets."""
        for row in self.target_rows:
            row.enabled_var.set(False)
            row.target.enabled = False
            self.disabled_categories.add(row.target.name)
        save_disabled_categories(self.disabled_categories)

    def _start_clean(self):
        """Start cleaning selected targets."""
        if not self.scan_result:
            return

        # Get enabled targets
        enabled = [t for t in self.scan_result.targets if t.enabled and t.size > 0]
        if not enabled:
            messagebox.showinfo("Nothing selected", "Select some items to clean first.")
            return

        # Confirm
        total = sum(t.size for t in enabled)
        running = get_running_apps()
        if running:
            hint = (f"⚠ Running right now: {', '.join(running)}.\n"
                    f"Their caches are partially locked — close them first for a deeper clean.")
        else:
            hint = "No cache-holding apps detected running. Good time to clean."

        if not messagebox.askyesno(
            "Confirm Clean",
            f"Clean {len(enabled)} categories?\n\n"
            f"This will free approximately {format_size(total)}.\n\n"
            f"{hint}"
        ):
            return

        self.scan_btn.configure(state='disabled')
        self.clean_btn.configure(state='disabled')

        # Show progress
        self.progress_frame.pack(fill='x', padx=20, pady=(0, 10), before=self.button_frame)
        self.progress_bar.configure(mode='determinate')
        self.progress_bar.set(0)

        # Start clean thread
        self._thread = threading.Thread(
            target=self._do_clean,
            args=(enabled,),
            daemon=True
        )
        self._thread.start()

    def _do_clean(self, targets: List[CleanTarget]):
        """Perform the clean in background."""
        def progress(msg: str, current: int, total: int):
            pct = current / total if total > 0 else 0
            self.after(0, lambda: self._update_clean_progress(msg, pct))

        cleaned_bytes, cleaned_files, skipped_files, errors = self.cleaner.clean(targets, progress_callback=progress)
        self.after(0, lambda: self._clean_complete(cleaned_bytes, cleaned_files, skipped_files, errors, targets))

    def _update_clean_progress(self, msg: str, pct: float):
        """Update clean progress display."""
        self.progress_label.configure(text=msg)
        self.progress_bar.set(pct)

    def _clean_complete(self, cleaned_bytes: int, cleaned_files: int, skipped_files: int,
                        errors: List[str], cleaned_targets: List[CleanTarget]):
        """Handle clean completion."""
        self.progress_frame.pack_forget()
        self.progress_bar.configure(mode='indeterminate')
        self.scan_btn.configure(state='normal')

        # Update UI for cleaned targets
        for row in self.target_rows:
            if row.target in cleaned_targets:
                row.set_cleaned()

        # Update stats
        stats = f"Cleaned {cleaned_files:,} files"
        if skipped_files:
            stats += f" ({skipped_files:,} in use, skipped)"
        self.stats_label.configure(text=stats)
        self.total_label.configure(text=f"Freed {format_size(cleaned_bytes)}")

        # Show results
        msg = f"Cleaned {format_size(cleaned_bytes)} ({cleaned_files:,} files)."
        if skipped_files:
            msg += (f"\n\n{skipped_files:,} files were in use and skipped. "
                    f"Close running apps and re-run for a deeper clean.")
        if errors:
            shown = "\n".join(errors[:5])
            if len(errors) > 5:
                shown += f"\n...and {len(errors) - 5} more"
            msg += f"\n\nIssues:\n{shown}"
        messagebox.showinfo("Complete", msg)


def run():
    """Run the application."""
    app = DustpanApp()
    app.mainloop()
