#!/usr/bin/env python3
"""
r2ai.py — Radare2 + Ollama reverse engineering assistant.

Usage:
    python3 r2ai.py <binary>                   # interactive REPL
    python3 r2ai.py <binary> --cmd "pdf @main" # one-shot analysis
    python3 r2ai.py <binary> --full            # full auto-analysis report
"""

import argparse
import sys
import json
import textwrap
from typing import Optional
from env_file import SYSTEM_PROMPT, OLLAMA_HOST, DEFAULT_MODEL

try:
    import r2pipe
except ImportError:
    sys.exit("[!] r2pipe not installed. Run: pip3 install r2pipe")

try:
    from ollama import Client
except ImportError:
    sys.exit("[!] ollama not installed. Run: pip3 install ollama")

from env_file import SYSTEM_PROMPT, OLLAMA_HOST, DEFAULT_MODEL, call_ollama
import hashlib
import os

try:
    from rich.console import Console
    from rich.markdown import Markdown
    from rich.panel import Panel
    from rich.prompt import Prompt
    from rich.table import Table
    from rich import print as rprint
    RICH = True
except ImportError:
    RICH = False



# ── Helpers ──────────────────────────────────────────────────────────────────

console = Console() if RICH else None

def pr(msg: str, style: str = ""):
    if RICH:
        if style:
            console.print(msg, style=style)
        else:
            console.print(msg)
    else:
        print(msg)

def pr_md(text: str):
    if RICH:
        console.print(Markdown(text))
    else:
        print(text)

def pr_panel(text: str, title: str = "", style: str = "cyan"):
    if RICH:
        console.print(Panel(text, title=title, border_style=style))
    else:
        print(f"\n--- {title} ---\n{text}\n")

# ── R2 Session ───────────────────────────────────────────────────────────────

class R2Session:
    def __init__(self, binary: str, flags: str = "-A"):
        pr(f"[bold green][*][/bold green] Opening {binary} with radare2 (analysis: {flags})..." if RICH else f"[*] Opening {binary}...")
        # Open without analysis flags so the r2pipe ?V handshake completes before
        # analysis starts. Passing -A via flags= causes r2 to finish and exit before
        # the handshake, resulting in a BrokenPipeError on PE and other binaries.
        self.r2 = r2pipe.open(binary)
        if flags:
            # Map CLI flags to their equivalent r2 commands
            _flag_to_cmd = {"-A": "aaa", "-AA": "aaaa"}
            analysis_cmd = _flag_to_cmd.get(flags, flags.lstrip("-"))
            self.r2.cmd(analysis_cmd)
        self._info_cache: Optional[dict] = None

    def cmd(self, command: str) -> str:
        """Run a radare2 command and return output."""
        try:
            return self.r2.cmd(command).strip()
        except Exception as e:
            return f"[r2 error] {e}"

    def cmdj(self, command: str) -> dict | list:
        """Run a radare2 command and return parsed JSON."""
        try:
            return self.r2.cmdj(command) or {}
        except Exception:
            return {}

    def info(self) -> dict:
        if not self._info_cache:
            self._info_cache = self.cmdj("ij")
        return self._info_cache

    def binary_summary(self) -> str:
        """Generate a brief summary of the binary for context."""
        info = self.info()
        core = info.get("core", {})
        bin_ = info.get("bin", {})
        lines = [
            f"File: {core.get('file', 'unknown')}",
            f"Format: {bin_.get('bintype', '?')} / {bin_.get('arch', '?')} {bin_.get('bits', '?')}-bit",
            f"OS: {bin_.get('os', '?')}",
            f"Stripped: {bin_.get('stripped', '?')}",
            f"PIE: {bin_.get('pic', '?')}",
            f"Canary: {bin_.get('canary', '?')}",
            f"NX: {bin_.get('nx', '?')}",
        ]
        # Add entry point
        ep = self.cmd("ie~[2]")
        if ep:
            lines.append(f"Entry point: {ep.split()[0] if ep.split() else ep}")
        # Function count
        fcount = self.cmd("aflc")
        lines.append(f"Functions found: {fcount}")
        return "\n".join(lines)

    def close(self):
        self.r2.quit()


# ── AI Client ────────────────────────────────────────────────────────────────

class AIAnalyst:
    def __init__(self, model: str = DEFAULT_MODEL, host: str = OLLAMA_HOST, binary_hash: str = "unknown"):
        self.client = Client(host=host)
        self.model = model
        self.host = host
        self.history: list[dict] = []
        self.session_file = os.path.expanduser(f"~/.r2ai_sessions/{binary_hash}.json")
        pr(f"[bold green][*][/bold green] Using model: [bold]{model}[/bold]" if RICH else f"[*] Model: {model}")
        self.load_session()

    def load_session(self):
        os.makedirs(os.path.dirname(self.session_file), exist_ok=True)
        if os.path.exists(self.session_file):
            try:
                with open(self.session_file, "r") as f:
                    self.history = json.load(f)
                pr(f"[yellow]Loaded previous session history ({len(self.history)} messages).[/yellow]" if RICH else "[*] Loaded session.")
            except:
                pass

    def save_session(self):
        try:
            with open(self.session_file, "w") as f:
                json.dump(self.history, f)
        except:
            pass

    def ask(self, prompt: str, context: str = "", stream: bool = True) -> str:
        """Send a prompt (with optional r2 context) to Ollama."""
        user_content = f"{context}\n\n{prompt}".strip() if context else prompt

        if stream and RICH:
            # If streaming, don't use the spinner because they compete for stdout
            response_text = call_ollama(prompt, context, model=self.model, host=self.host, history=self.history, stream=True)
        elif RICH:
            with console.status("[bold cyan]Thinking...[/bold cyan]"):
                response_text = call_ollama(prompt, context, model=self.model, host=self.host, history=self.history, stream=False)
        else:
            response_text = call_ollama(prompt, context, model=self.model, host=self.host, history=self.history, stream=stream)

        self.history.append({"role": "user", "content": user_content})
        self.history.append({"role": "assistant", "content": response_text})
        
        if len(self.history) > 10:
            self.history = self.history[-10:]
            
        self.save_session()
        return response_text

    def reset(self):
        self.history = []
        self.save_session()
        pr("[yellow]Conversation history cleared.[/yellow]" if RICH else "[*] History cleared.")


# ── Canned Analysis Tasks ─────────────────────────────────────────────────────

def analyze_function(r2: R2Session, ai: AIAnalyst, addr: str) -> str:
    """Decompile/disassemble a function and ask AI to explain it."""
    # Try pdc (decompiler pseudo-code) first, fall back to pdf
    pdc = r2.cmd(f"pdc @ {addr}")
    pdf = r2.cmd(f"pdf @ {addr}")
    fd = r2.cmd(f"fd @ {addr}").strip()
    fname = fd.split()[0] if fd else addr
    
    # Cross-references context
    xrefs_to = r2.cmd(f"axf @ {addr}")
    xrefs_from = r2.cmd(f"axg @ {addr}")

    context = f"Function: {fname} at {addr}\n\n"
    if xrefs_to:
        context += f"Callers (axf):\n```\n{xrefs_to}\n```\n\n"
    if xrefs_from:
        context += f"Calls made (axg):\n```\n{xrefs_from}\n```\n\n"

    if pdc and "invalid" not in pdc.lower():
        context += f"Pseudo-code (pdc):\n```c\n{pdc}\n```\n\n"
    context += f"Disassembly (pdf):\n```asm\n{pdf}\n```"

    return ai.ask("Analyze this function. What does it do? Flag any security-relevant behavior.", context)


def analyze_strings(r2: R2Session, ai: AIAnalyst) -> str:
    """Extract strings and ask AI to identify interesting ones."""
    strings = r2.cmd("izz")  # full strings output including addresses and sections
    if not strings:
        strings = r2.cmd("iz")
    context = f"Strings extracted from binary:\n{strings[:6000]}"  # cap size
    return ai.ask("Categorize these strings. Highlight anything suspicious, like C2 addresses, crypto keys, debug messages, or credentials.", context)


def analyze_imports(r2: R2Session, ai: AIAnalyst) -> str:
    """List imports and ask AI to identify capability clusters."""
    imports = r2.cmd("ii")
    info = r2.cmd("ij")
    context = f"Binary Info (ij):\n{info}\n\nImports (ii):\n{imports}"
    return ai.ask("Group these imports by capability (network, crypto, file I/O, process injection, anti-debug, etc.) and describe what the binary likely does.", context)


def full_report(r2: R2Session, ai: AIAnalyst, top_n: int = 5) -> str:
    """Run a comprehensive automated analysis."""
    pr("\n[bold cyan]== Full Auto-Analysis ==[/bold cyan]" if RICH else "\n== Full Auto-Analysis ==")

    summary = r2.binary_summary()
    pr_panel(summary, title="Binary Info", style="green")

    import concurrent.futures
    
    sections = {}

    def do_imports():
        return analyze_imports(r2, ai)
        
    def do_strings():
        return analyze_strings(r2, ai)
        
    def do_func(addr):
        return analyze_function(r2, ai, addr)

    pr("[cyan]→ Spawning analysis tasks in parallel...[/cyan]" if RICH else "→ Analyzing...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=top_n+2) as executor:
        future_to_name = {
            executor.submit(do_imports): "Imports",
            executor.submit(do_strings): "Strings"
        }
        
        funcs_json = r2.cmdj("aflj")
        if funcs_json:
            real_funcs = [f for f in funcs_json if not f.get("name", "").startswith("sym.imp.")]
            top_funcs = sorted(real_funcs, key=lambda f: f.get("size", 0), reverse=True)[:top_n]
            for f in top_funcs:
                addr = hex(f.get("offset", 0))
                name = f.get("name", addr)
                future_to_name[executor.submit(do_func, addr)] = f"Function: {name}"

        for future in concurrent.futures.as_completed(future_to_name):
            name = future_to_name[future]
            try:
                sections[name] = future.result()
                pr(f"  [green]✓ {name} complete[/green]" if RICH else f"  ✓ {name}")
            except Exception as exc:
                sections[name] = f"Analysis failed: {exc}"
                pr(f"  [red]✗ {name} failed: {exc}[/red]" if RICH else f"  ✗ {name} failed")

    # Final summary
    # Truncate each section to ensure we don't blow out the context window (qwen has 32k, let's keep total to 25k chars)
    all_context = ""
    for k, v in sections.items():
        all_context += f"## {k}\n{v[:3000]}\n\n"
        
    sections["Overall Assessment"] = ai.ask(
        "Based on everything analyzed, provide a final assessment: "
        "What is this binary? Malware? Tool? What are the key risks or behaviors?",
        all_context
    )

    # Print all sections
    for title, content in sections.items():
        pr(f"\n[bold magenta]── {title} ──[/bold magenta]" if RICH else f"\n── {title} ──")
        pr_md(content)

    return "\n\n".join(f"## {k}\n{v}" for k, v in sections.items())


# ── REPL ─────────────────────────────────────────────────────────────────────

HELP_TEXT = """
**Commands:**
  `analyze [addr]`      - AI analysis of function at addr (default: main)
  `decompile [addr]`    - AI analysis using Ghidra pdg (default: main)
  `imports`             - AI analysis of binary imports
  `strings`             - AI analysis of binary strings
  `full`                - Full automated analysis report
  `r2 <cmd>`            - Run raw radare2 command
  `info`                - Show binary information
  `funcs`               - List all functions
  `model <name>`        - Switch Ollama model
  `reset`               - Clear AI conversation history
  `save [file]`         - Save session transcript (default auto-timestamps)
  `help`                - Show this help
  `quit / exit`         - Exit

Or just type any question — AI will answer with binary context.
"""

def repl(r2: R2Session, ai: AIAnalyst):
    summary = r2.binary_summary()

    if RICH:
        console.print(Panel(
            f"[green]{summary}[/green]",
            title="[bold]r2ai — Radare2 + Ollama RE Assistant[/bold]",
            border_style="cyan"
        ))
        console.print("[dim]Type [bold]help[/bold] for commands, [bold]quit[/bold] to exit.[/dim]\n")
    else:
        print(f"\nr2ai — Radare2 + Ollama\n{summary}\nType 'help' or 'quit'\n")

    transcript: list[str] = [f"# Binary Info\n{summary}\n"]

    while True:
        try:
            if RICH:
                user_input = Prompt.ask("[bold green]r2ai[/bold green]").strip()
            else:
                user_input = input("r2ai> ").strip()
        except (EOFError, KeyboardInterrupt):
            pr("\n[yellow]Bye![/yellow]" if RICH else "\nBye!")
            break

        if not user_input:
            continue

        parts = user_input.split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1] if len(parts) > 1 else ""

        if cmd in ("quit", "exit", "q"):
            pr("[yellow]Bye![/yellow]" if RICH else "Bye!")
            break

        elif cmd == "help":
            if RICH:
                console.print(Markdown(HELP_TEXT))
            else:
                print(HELP_TEXT)

        elif cmd == "info":
            pr_panel(r2.binary_summary(), title="Binary Info", style="green")

        elif cmd == "funcs":
            out = r2.cmd("afl")
            pr(out)

        elif cmd == "r2":
            if not arg:
                pr("[red]Usage: r2 <command>[/red]" if RICH else "Usage: r2 <command>")
            else:
                out = r2.cmd(arg)
                pr(out)
                transcript.append(f"r2> {arg}\n{out}\n")

        elif cmd == "analyze":
            addr = arg if arg else "main"
            pr(f"[cyan]Analyzing {addr}...[/cyan]" if RICH else f"Analyzing {addr}...")
            result = analyze_function(r2, ai, addr)
            pr_md(result)
            transcript.append(f"## analyze {addr}\n{result}\n")
            
        elif cmd == "decompile":
            addr = arg if arg else "main"
            pr(f"[cyan]Decompiling {addr}...[/cyan]" if RICH else f"Decompiling {addr}...")
            # Try pdg, fallback to pdc
            pdg = r2.cmd(f"pdg @ {addr}")
            if not pdg or "invalid" in pdg.lower() or "error" in pdg.lower():
                pdg = r2.cmd(f"pdc @ {addr}")
            context = f"Decompilation of {addr}:\n```c\n{pdg}\n```"
            result = ai.ask("Analyze this decompiled C code. Explain what it does, rename variables/parameters with meaningful names, and flag any security concerns.", context)
            pr_md(result)
            transcript.append(f"## decompile {addr}\n{result}\n")

        elif cmd == "imports":
            pr("[cyan]Analyzing imports...[/cyan]" if RICH else "Analyzing imports...")
            result = analyze_imports(r2, ai)
            pr_md(result)
            transcript.append(f"## imports\n{result}\n")

        elif cmd == "strings":
            pr("[cyan]Analyzing strings...[/cyan]" if RICH else "Analyzing strings...")
            result = analyze_strings(r2, ai)
            pr_md(result)
            transcript.append(f"## strings\n{result}\n")

        elif cmd == "full":
            result = full_report(r2, ai)
            transcript.append(f"## full report\n{result}\n")

        elif cmd == "reset":
            ai.reset()

        elif cmd == "model":
            if not arg:
                pr(f"Current model: {ai.model}")
            else:
                ai.model = arg
                pr(f"[green]Switched to model: {arg}[/green]" if RICH else f"Model: {arg}")

        elif cmd == "save":
            import time
            fname = arg if arg else f"r2ai_session_{int(time.time())}.md"
            if os.path.exists(fname) and not arg:
                pr(f"[red]File {fname} already exists, not overwriting.[/red]" if RICH else f"File {fname} exists.")
                continue
            with open(fname, "w") as f:
                f.write("\n".join(transcript))
            pr(f"[green]Saved to {fname}[/green]" if RICH else f"Saved to {fname}")

        else:
            current_addr = r2.cmd("s").strip()
            pdf = r2.cmd("pdf")
            axf = r2.cmd("axf")
            axg = r2.cmd("axg")
            
            context = f"Binary context:\n{summary}\n\nCurrent Address: {current_addr}\nCurrent Function Disassembly:\n```asm\n{pdf}\n```\n"
            if axf: context += f"Callers (axf):\n```\n{axf}\n```\n"
            if axg: context += f"Calls made (axg):\n```\n{axg}\n```\n"
            
            if len(transcript) > 2:
                context += "\nRecent Transcript:\n" + "\n".join(transcript[-3:])
                
            pr("[cyan]Asking AI...[/cyan]" if RICH else "Asking...")
            result = ai.ask(user_input, context)
            pr_md(result)
            transcript.append(f"**Q:** {user_input}\n\n{result}\n")
            
            import re
            renames = re.findall(r"afvn?\s+([a-zA-Z0-9_]+)\s+([a-zA-Z0-9_]+)", result)
            if renames:
                if RICH:
                    do_rename = Prompt.ask(f"[yellow]Apply {len(renames)} suggested renames (afvn)?[/yellow]", choices=["y", "n"], default="y")
                else:
                    do_rename = input(f"Apply {len(renames)} suggested renames? [y/N]: ").strip().lower()
                
                if do_rename == 'y':
                    for new_name, old_name in renames:
                        r2.cmd(f"afvn {new_name} {old_name}")
                    pr("[green]Renames applied![/green]")


# ── Entry Point ───────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Radare2 + Ollama reverse engineering assistant"
    )
    parser.add_argument("binary", help="Binary to analyze")
    parser.add_argument("--model", "-m", default=DEFAULT_MODEL,
                        help=f"Ollama model to use (default: {DEFAULT_MODEL})")
    parser.add_argument("--host", default=OLLAMA_HOST,
                        help=f"Ollama host (default: {OLLAMA_HOST})")
    parser.add_argument("--cmd", "-c",
                        help="Run a single r2 command and ask AI about it, then exit")
    parser.add_argument("--full", "-f", action="store_true",
                        help="Run full automated analysis report, then exit")
    parser.add_argument("--depth", type=int, default=5,
                        help="Number of top functions to analyze in full report (default: 5)")
    parser.add_argument("--no-analysis", "-n", action="store_true",
                        help="Skip initial radare2 analysis (faster open, use for large binaries)")
    args = parser.parse_args()

    flags = "" if args.no_analysis else "-A"
    r2 = R2Session(args.binary, flags=flags)
    binary_hash = r2.info().get('core', {}).get('sha256', 'unknown') if r2.info() else "unknown"
    ai = AIAnalyst(model=args.model, host=args.host, binary_hash=binary_hash)

    try:
        if args.cmd:
            out = r2.cmd(args.cmd)
            pr(f"[dim]r2> {args.cmd}[/dim]" if RICH else f"r2> {args.cmd}")
            pr(out)
            summary = r2.binary_summary()
            context = f"Binary context:\n{summary}\n\nCommand executed: '{args.cmd}'\nOutput:\n{out}"
            result = ai.ask(f"Explain the output of this radare2 command: '{args.cmd}'", context)
            pr_md(result)
        elif args.full:
            full_report(r2, ai, top_n=args.depth)
        else:
            repl(r2, ai)
    finally:
        r2.close()


if __name__ == "__main__":
    main()
