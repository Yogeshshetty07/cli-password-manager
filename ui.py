"""
Rich terminal UI: banners, tables, panels, menus, clipboard, spinners.
"""

import threading
import time
from typing import Dict, Any, Optional, List

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.prompt import Prompt, Confirm
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.columns import Columns
from rich import box

try:
    import pyperclip
    CLIPBOARD_AVAILABLE = True
except ImportError:
    CLIPBOARD_AVAILABLE = False

import sys
import io

# Force UTF-8 stdout for Windows legacy console compatibility
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')

console = Console(force_terminal=True)

# ── ASCII Art Banner ───────────────────────────────────────────────────
BANNER = r"""[bold bright_cyan]
  _____                ______          _   
 |  __ \              |  ____|        | |  
 | |__) |_ _ ___ ___  | |__ ___  _ __| |_ 
 |  ___/ _` / __/ __| |  __/ _ \| '__| __|
 | |  | (_| \__ \__ \ | | | (_) | |  | |_ 
 |_|   \__,_|___/___/ |_|  \___/|_|   \__|
[/bold bright_cyan]
[dim]  [LOCKED] AES-256 Encrypted Password Vault  |  Zero-Knowledge Local Storage[/dim]"""


def print_banner() -> None:
    """Display the application banner in a styled panel."""
    console.print(Panel(
        BANNER,
        border_style="bright_blue",
        padding=(0, 2),
    ))
    console.print()



def print_success(msg: str) -> None:
    console.print(f"[bold green]  ✅ {msg}[/bold green]")

def print_error(msg: str) -> None:
    console.print(f"[bold red]  ❌ {msg}[/bold red]")

def print_warning(msg: str) -> None:
    console.print(f"[bold yellow]  ⚠️  {msg}[/bold yellow]")

def print_info(msg: str) -> None:
    console.print(f"[bold cyan]  ℹ️  {msg}[/bold cyan]")


# ── Master Password Prompt ─────────────────────────────────────────────

def get_master_password(confirm: bool = False) -> str:
    """
    Prompt the user for their master password (hidden input).
    If confirm=True, require typing it twice.
    """
    while True:
        pw = Prompt.ask("[bold bright_magenta]🔑 Master Password[/bold bright_magenta]", password=True)
        if not pw:
            print_error("Password cannot be empty.")
            continue
        if not confirm:
            return pw
        pw2 = Prompt.ask("[bold bright_magenta]🔑 Confirm Master Password[/bold bright_magenta]", password=True)
        if pw == pw2:
            return pw
        print_error("Passwords do not match. Please try again.")


# ── Entry Display ──────────────────────────────────────────────────────

def display_entry(entry, show_password: bool = False) -> None:
    """Show a single vault entry in a rich panel."""
    pw_display = entry.password if show_password else "••••••••••••"

    content = (
        f"[bright_cyan]🆔 ID:[/bright_cyan]        {entry.id}\n"
        f"[bright_cyan]👤 Username:[/bright_cyan]  {entry.username}\n"
        f"[bright_cyan]🔒 Password:[/bright_cyan]  {pw_display}\n"
        f"[bright_cyan]🌐 URL:[/bright_cyan]       {entry.url or '—'}\n"
        f"[bright_cyan]📁 Category:[/bright_cyan]  {entry.category}\n"
        f"[bright_cyan]📝 Notes:[/bright_cyan]     {entry.notes or '—'}\n"
        f"[dim]Created: {entry.created_at}  •  Updated: {entry.updated_at}[/dim]"
    )

    console.print(Panel(
        content,
        title=f"[bold bright_white]🔑 {entry.title}[/bold bright_white]",
        border_style="bright_cyan",
        padding=(1, 2),
    ))


def display_entries_table(entries: list, show_passwords: bool = False) -> None:
    """Display all vault entries in a rich table."""
    if not entries:
        print_info("Your vault is empty. Use 'add' to store your first password.")
        return

    table = Table(
        title="🔑 Vault Entries",
        box=box.ROUNDED,
        header_style="bold bright_cyan",
        border_style="bright_blue",
        title_style="bold bright_white",
        show_lines=True,
        padding=(0, 1),
    )

    table.add_column("#", style="dim", width=4, justify="right")
    table.add_column("ID", style="bright_yellow", width=10)
    table.add_column("Title", style="bold bright_white", min_width=14)
    table.add_column("Username", style="bright_green", min_width=14)
    table.add_column("Password", min_width=14)
    table.add_column("Category", style="bright_magenta", width=12)
    table.add_column("Updated", style="dim", width=12)

    for i, entry in enumerate(entries, 1):
        pw = entry.password if show_passwords else "••••••••"
        pw_style = "" if show_passwords else "dim"
        updated = entry.updated_at[:10] if entry.updated_at else "—"
        row_style = "" if i % 2 == 0 else "on grey15"

        table.add_row(
            str(i),
            entry.id,
            entry.title,
            entry.username,
            Text(pw, style=pw_style),
            entry.category,
            updated,
            style=row_style,
        )

    console.print()
    console.print(table)
    console.print(f"[dim]  Total entries: {len(entries)}[/dim]")
    console.print()


# ── Strength Meter ─────────────────────────────────────────────────────

def display_strength_meter(strength_result: Dict[str, Any]) -> None:
    """Display a visual password strength meter."""
    score = strength_result["score"]
    label = strength_result["label"]
    color = strength_result["color"]
    entropy = strength_result["entropy"]
    bar = strength_result.get("bar", "▱▱▱▱▱")
    feedback = strength_result.get("feedback", [])

    meter = f"[{color}]{bar}[/{color}]  [{color}]{label}[/{color}]"
    entropy_text = f"[dim]Entropy: {entropy} bits[/dim]"

    feedback_lines = "\n".join(f"  [dim]→ {fb}[/dim]" for fb in feedback)

    content = f"{meter}    {entropy_text}\n{feedback_lines}"

    console.print(Panel(
        content,
        title="[bold]🛡️ Password Strength[/bold]",
        border_style=color,
        padding=(0, 2),
    ))


# ── Audit Report ───────────────────────────────────────────────────────

def display_audit_report(audit_result: Dict[str, Any]) -> None:
    """Show security health audit results in a styled panel."""
    total = audit_result["total"]
    weak = audit_result["weak"]
    reused = audit_result["reused"]
    old = audit_result["old"]
    health = audit_result["overall_health"]
    dist = audit_result["score_distribution"]

    # Health color
    health_colors = {
        "Excellent": "bright_green",
        "Good": "green",
        "Fair": "yellow",
        "Needs Improvement": "bright_red",
        "Critical": "red",
        "No Entries": "dim",
    }
    hcolor = health_colors.get(health, "white")

    lines = [
        f"[bold]📊 Total Entries:[/bold] {total}",
        f"[bold]🏥 Overall Health:[/bold] [{hcolor}]{health}[/{hcolor}]",
        "",
        "[bold]Score Distribution:[/bold]",
        f"  [red]Very Weak (0):[/red]   {dist.get(0, 0)}",
        f"  [bright_red]Weak (1):[/bright_red]        {dist.get(1, 0)}",
        f"  [yellow]Fair (2):[/yellow]        {dist.get(2, 0)}",
        f"  [green]Strong (3):[/green]      {dist.get(3, 0)}",
        f"  [bright_green]Fortress (4):[/bright_green]    {dist.get(4, 0)}",
    ]

    if weak:
        lines.append("")
        lines.append(f"[bold red]⚠ Weak Passwords ({len(weak)}):[/bold red]")
        for w in weak:
            lines.append(f"  [red]• {w['title']} — {w['label']} ({w['entropy']} bits)[/red]")

    if reused:
        lines.append("")
        lines.append(f"[bold bright_red]♻ Reused Passwords ({len(reused)}):[/bold bright_red]")
        for r in reused:
            titles = ", ".join(r["titles"])
            lines.append(f"  [bright_red]• Shared by: {titles}[/bright_red]")

    if old:
        lines.append("")
        lines.append(f"[bold yellow]🕐 Old Passwords ({len(old)}):[/bold yellow]")
        for o in old:
            lines.append(f"  [yellow]• {o['title']} — {o['age_days']} days old[/yellow]")

    console.print(Panel(
        "\n".join(lines),
        title="[bold]🔍 Vault Security Audit[/bold]",
        border_style=hcolor,
        padding=(1, 2),
    ))


# ── Clipboard ──────────────────────────────────────────────────────────

def copy_to_clipboard(text: str, auto_clear_seconds: int = 15) -> None:
    """Copy text to clipboard and auto-clear after timeout."""
    if not CLIPBOARD_AVAILABLE:
        print_warning("Clipboard not available. Install pyperclip.")
        return

    try:
        pyperclip.copy(text)
        print_success(f"Copied to clipboard! Auto-clears in {auto_clear_seconds}s.")

        def _clear():
            time.sleep(auto_clear_seconds)
            try:
                pyperclip.copy("")
            except Exception:
                pass

        t = threading.Thread(target=_clear, daemon=True)
        t.start()
    except Exception as e:
        print_error(f"Clipboard error: {e}")


# ── Interactive Menu ───────────────────────────────────────────────────

MENU_ITEMS = [
    ("1", "Add Password",      "add",      "bright_green"),
    ("2", "Get Password",      "get",      "bright_cyan"),
    ("3", "List All Passwords", "list",     "bright_blue"),
    ("4", "Search Passwords",  "search",   "bright_magenta"),
    ("5", "Edit Password",     "edit",     "yellow"),
    ("6", "Delete Password",   "delete",   "bright_red"),
    ("7", "Generate Password", "generate", "bright_green"),
    ("8", "Security Audit",    "audit",    "bright_yellow"),
    ("9", "Export Vault",      "export",   "bright_cyan"),
    ("10","Import Vault",      "import",   "bright_blue"),
    ("0", "Exit / Lock Vault", "exit",     "red"),
]


def show_interactive_menu() -> str:
    """Display numbered command menu and return selected command name."""
    lines = []
    for num, label, _, color in MENU_ITEMS:
        pad = " " if len(num) == 1 else ""
        lines.append(f"  [{color}][bold]{pad}{num}[/bold]  ➜  {label}[/{color}]")

    console.print(Panel(
        "\n".join(lines),
        title="[bold bright_white]📋 Main Menu[/bold bright_white]",
        border_style="bright_blue",
        padding=(1, 2),
    ))

    choice = Prompt.ask("[bold bright_white]Select option[/bold bright_white]")
    for num, _, cmd, _ in MENU_ITEMS:
        if choice.strip() == num:
            return cmd
    return choice.strip().lower()


# ── Animated Operation Context Manager ─────────────────────────────────

class animated_operation:
    """Context manager that shows a spinner animation during operations."""

    def __init__(self, description: str = "Processing..."):
        self.description = description
        self.progress = Progress(
            SpinnerColumn("dots", style="bright_cyan"),
            TextColumn("[bold bright_white]{task.description}[/bold bright_white]"),
            console=console,
            transient=True,
        )

    def __enter__(self):
        self.progress.start()
        self.task = self.progress.add_task(self.description)
        return self

    def __exit__(self, *args):
        self.progress.stop()
