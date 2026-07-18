#!/usr/bin/env python3
import sys
from ollama import Client
from env_file import SYSTEM_PROMPT, OLLAMA_HOST, DEFAULT_MODEL

try:
    from rich.console import Console
    from rich.markdown import Markdown
    RICH = True
    console = Console()
except ImportError:
    RICH = False

import os

raw_c = False
quiet = False
eval_cmds = []
is_recursive = False
is_deep = False
extract_prefix = None
use_history = False

args = sys.argv[1:]
if "--raw-c" in args:
    raw_c = True
    args.remove("--raw-c")

if "--quiet" in args:
    quiet = True
    args.remove("--quiet")

if "--history" in args:
    use_history = True
    args.remove("--history")

if "--recursive" in args:
    is_recursive = True
    args.remove("--recursive")
    
if "--deep" in args:
    is_deep = True
    is_recursive = True
    args.remove("--deep")

if "--extract" in args:
    idx = args.index("--extract")
    extract_prefix = args[idx+1]
    args.pop(idx)
    args.pop(idx)

# Handle multiple --eval arguments
while "--eval" in args:
    idx = args.index("--eval")
    eval_cmds.append(args[idx+1])
    args.pop(idx)
    args.pop(idx)

prompt = " ".join(args) or "Analyze this."

context_parts = []

if eval_cmds or is_recursive:
    import r2pipe
    import json
    r2 = r2pipe.open()
    
    def get_decomp(addr=None):
        cmd = f"pdg @ {addr}" if addr else "pdg"
        dec = r2.cmd(cmd)
        if not dec or "invalid" in dec.lower() or "error" in dec.lower():
            cmd = f"pdc @ {addr}" if addr else "pdc"
            dec = r2.cmd(cmd)
        return dec
        
    for cmd in eval_cmds:
        out = r2.cmd(cmd)
        context_parts.append(f"==== Output of: {cmd} ====\n{out}")
        
    if is_recursive:
        context_parts.append(f"==== Current Function Decompilation ====\n{get_decomp()}")
        
        if is_deep:
            axf = r2.cmd("axf")
            if axf:
                context_parts.append(f"==== Callers (axf) ====\n{axf}")
        
        calls = r2.cmdj("axlj") or []
        called_addrs = list(set([c.get("to") for c in calls if c.get("to")]))
        
        MAX_CALLED = 15
        for addr in called_addrs[:MAX_CALLED]:
            dec = get_decomp(addr)
            if dec and "invalid" not in dec.lower():
                context_parts.append(f"==== Decompilation of called function at {hex(addr)} ====\n{dec}")
                
        if len(called_addrs) > MAX_CALLED:
            context_parts.append(f"... {len(called_addrs) - MAX_CALLED} more called functions omitted due to size limits.")

    r2.quit()
    
    # Read stdin as well, non-blocking if possible
    if not sys.stdin.isatty():
        stdin_data = sys.stdin.read().strip()
        if stdin_data:
            context_parts.append(stdin_data)
else:
    context_parts.append(sys.stdin.read())

context = "\n\n".join(context_parts)

if len(context) > 100000:
    context = context[:100000] + "\n...[TRUNCATED DUE TO SIZE]..."
context = context.strip()

if not context:
    sys.exit("[!] No input received (stdin or --eval).")

# auto-inject binary context r2 provides for free
ctx_parts = []
for var, label in [("R2_FILE","File"), ("R2_ARCH","Arch"), ("R2_BITS","Bits"), ("R2_OS","OS")]:
    val = os.environ.get(var)
    if val:
        ctx_parts.append(f"{label}: {val}")
if ctx_parts:
    context = "[Binary: " + ", ".join(ctx_parts) + "]\n\n" + context

try:
    from env_file import call_ollama, call_nvidia, NVIDIA_MODEL

    use_ollama = os.environ.get("USE_OLLAMA", "1").strip().lower() not in ("0", "false", "no")

    system_prompt = "You are an expert reverse engineer. Rewrite the provided decompiled C code into clean, highly readable C code. Remove Ghidra-specific types (e.g., undefined8) and use standard C types. Do not use markdown blocks, output ONLY raw C code." if raw_c else None

    active_model = DEFAULT_MODEL if use_ollama else NVIDIA_MODEL
    if not quiet:
        backend_label = f"Ollama ({active_model})" if use_ollama else f"NVIDIA NIM ({active_model})"
        if RICH:
            console.print(f"\n[cyan]--- AI Analysis ({backend_label}) ---[/cyan]\n[dim]Thinking...[/dim]\n")
        else:
            print(f"\n--- AI Analysis ({backend_label}) ---\nThinking...\n")

    history = []
    session_file = None
    if use_history:
        import hashlib
        import json
        r2_file = os.environ.get("R2_FILE", "")
        binary_hash = "unknown"
        if r2_file and os.path.exists(r2_file):
            try:
                with open(r2_file, "rb") as f:
                    binary_hash = hashlib.sha256(f.read()).hexdigest()
            except Exception:
                binary_hash = hashlib.sha256(r2_file.encode()).hexdigest()

        session_file = os.path.expanduser(f"~/.r2ai_sessions/{binary_hash}.json")
        if os.path.exists(session_file):
            try:
                with open(session_file, "r") as f:
                    history = json.load(f)
            except Exception:
                pass

    def _call(prompt, context, system, history):
        if use_ollama:
            return call_ollama(prompt=prompt, context=context, system=system, history=history)
        else:
            return call_nvidia(prompt=prompt, context=context, system=system, history=history)

    if RICH and not quiet:
        from rich.console import Console
        with Console().status("[bold cyan]Thinking...[/bold cyan]"):
            response_text = _call(prompt=prompt, context=context, system=system_prompt, history=history)
    else:
        response_text = _call(prompt=prompt, context=context, system=system_prompt, history=history)
    
    if use_history and session_file:
        import json
        user_msg = f"{context}\n\n{prompt}".strip() if context else prompt.strip()
        history.append({"role": "user", "content": user_msg})
        history.append({"role": "assistant", "content": response_text})
        
        # Keep only the last 5 interactions (10 messages) to avoid context blowout
        if len(history) > 10:
            history = history[-10:]
            
        os.makedirs(os.path.dirname(session_file), exist_ok=True)
        try:
            with open(session_file, "w") as f:
                json.dump(history, f)
        except Exception as e:
            pass
    
    if extract_prefix:
        filtered = []
        for line in response_text.splitlines():
            line = line.strip()
            if line.startswith(extract_prefix):
                filtered.append(line)
        response_text = "\n".join(filtered)
    
    if quiet:
        print(response_text)
    elif RICH and not raw_c:
        console.print(Markdown(response_text))
    else:
        print(response_text)

except Exception as e:
    msg = f"[!] Error contacting Ollama ({OLLAMA_HOST}): {e}"
    if RICH:
        Console().print(f"[red]{msg}[/red]")
    else:
        print(msg)
    sys.exit(1)
