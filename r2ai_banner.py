#!/usr/bin/env python3
"""
r2ai_banner.py - Print a binary summary panel on radare2 startup.

Called from r2ai_plugin.r2 via the !python3 shell escape:
  !python3 /home/kali/r2ai-workflow/r2ai_banner.py

Uses R2_FILE env var (set by r2 for all child processes) to open a fresh
r2pipe session and gather binary info.
"""

import sys
import os

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    RICH = True
except ImportError:
    RICH = False

try:
    import r2pipe
except ImportError:
    sys.exit("[r2ai] r2pipe not installed.")

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
MODEL = os.environ.get("R2AI_MODEL", "qwen2.5-coder:7b")


def gather_info(binary: str) -> dict:
    """Gather binary info from r2 environment variables."""
    return {
        "File":      os.environ.get("R2_FILE", binary),
        "Arch":      f"{os.environ.get('R2_ARCH', '?')} {os.environ.get('R2_BITS', '?')}-bit",
        "Endian":    os.environ.get("R2_ENDIAN", "?"),
        "Baddr":     os.environ.get("R2_BADDR", "?"),
        "Entry":     os.environ.get("R2_XADDR", os.environ.get("R2_ADDR", "?")),
        "Size":      os.environ.get("R2_SIZE", "?"),
    }


def print_rich(summary: dict):
    console = Console()

    table = Table(title="Binary Context", style="cyan")
    table.add_column("Property", style="bold yellow")
    table.add_column("Value", style="green")

    for k, v in summary.items():
        table.add_row(k, str(v))

    footer = Text()
    footer.append("\nModel : ", style="dim")
    footer.append(MODEL, style="bold yellow")
    footer.append("    Host : ", style="dim")
    footer.append(OLLAMA_HOST, style="dim")
    footer.append("\n")
    footer.append("Aliases : ", style="dim")
    footer.append("$aif", style="bold green")
    footer.append("  ", style="")
    footer.append("$ais", style="bold green")
    footer.append("  ", style="")
    footer.append("$aii", style="bold green")
    footer.append("  ", style="")
    footer.append("$aic", style="bold green")
    footer.append("   (func / strings / imports / ghidra)", style="dim")

    grid = Table.grid(padding=(0, 0))
    grid.add_row(table)
    grid.add_row(footer)

    console.print(Panel(
        grid,
        title="[bold green]r2ai[/bold green] [dim]Radare2 + Ollama[/dim]",
        border_style="cyan",
        expand=False,
    ))


def print_plain(summary: dict):
    print("\n=== r2ai - Radare2 + Ollama ===")
    for k, v in summary.items():
        print(f"  {k:<12} {v}")
    print(f"\n  Model  : {MODEL}")
    print("  Aliases: $aif  $ais  $aii  $aic")
    print("================================\n")


def main():
    binary = os.environ.get("R2_FILE", "").strip()
    if not binary:
        # fallback: passed as argument
        binary = sys.argv[1] if len(sys.argv) > 1 else ""
    if not binary:
        return

    try:
        summary = gather_info(binary)
    except Exception as e:
        print(f"[r2ai banner] Could not open binary: {e}", file=sys.stderr)
        return

    if RICH:
        print_rich(summary)
    else:
        print_plain(summary)


if __name__ == "__main__":
    main()
