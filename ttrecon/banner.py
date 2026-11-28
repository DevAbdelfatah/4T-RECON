"""
Terminal Banner and Branding for 4T-RECON.
PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO
"""

import os
import sys

# Windows UTF-8 and ANSI escape support
if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    os.system("")  # Activates VT100 ANSI sequences on Windows 10/11 cmd.exe

BANNER_TEXT = r"""
  ██╗  ██╗████████╗    ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗
  ██║  ██║╚══██╔══╝    ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║
  ███████║   ██║       ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║
  ╚════██║   ██║       ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║
       ██║   ██║  ════ ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║
       ╚═╝   ╚═╝       ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
"""

ATTRIBUTION = "PROGRAMMER BY : ABDELFATTAH ABDELHAMED - DEBO"
TAGLINE = "Defensive Attack Surface Intelligence & Security Audit Engine"
VERSION = "v1.0.0"


def get_plain_banner() -> str:
    lines = [
        BANNER_TEXT,
        f"  [ {TAGLINE} | {VERSION} ]",
        f"  [ {ATTRIBUTION} ]",
        "  " + "─" * 68,
    ]
    return "\n".join(lines)


def display_banner(quiet: bool = False) -> None:
    """Print the formatted branded terminal banner."""
    if quiet:
        return

    try:
        from rich.console import Console
        from rich.text import Text

        console = Console()
        banner_styled = Text(BANNER_TEXT, style="bold cyan")
        meta_text = Text()
        meta_text.append(f"  {TAGLINE}\n", style="bold white")
        meta_text.append(f"  Version: {VERSION} | License: MIT\n", style="bright_black")
        meta_text.append(f"  ★ {ATTRIBUTION} ★", style="bold yellow on blue")

        console.print(banner_styled)
        console.print(meta_text)
        console.print("  [cyan]" + "─" * 68 + "[/cyan]\n")
    except ImportError:
        # Graceful ANSI fallback if rich is not installed
        CYAN = "\033[0;36m"
        YELLOW = "\033[1;33m"
        BLUE_BG = "\033[44m"
        RESET = "\033[0m"
        BOLD = "\033[1m"
        print(f"{CYAN}{BANNER_TEXT}{RESET}")
        print(f"  {BOLD}{TAGLINE}{RESET} ({VERSION})")
        print(f"  {BLUE_BG}{YELLOW} ★ {ATTRIBUTION} ★ {RESET}")
        print(f"  {CYAN}{'─' * 68}{RESET}\n")
