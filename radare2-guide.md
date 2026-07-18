# Radare2 Guide

Radare2 (r2) is a free, open-source reverse engineering framework. It provides a command-line toolkit for disassembling, debugging, analyzing, and patching binaries across many architectures and formats.

---

## Installation

```bash
# Kali / Debian / Ubuntu
sudo apt install radare2

# From source (latest)
git clone https://github.com/radareorg/radare2
cd radare2 && sys/install.sh
```

Verify:
```bash
r2 -v
```

---

## Opening a Binary

```bash
r2 /path/to/binary          # open without analysis
r2 -A /path/to/binary       # open + run full analysis (aaa)
r2 -d /path/to/binary       # open in debug mode
r2 -w /path/to/binary       # open in write mode (patching)
```

`-A` runs `aaa` automatically — it analyzes functions, strings, imports, and cross-references. Use it for most static analysis sessions.

---

## Basic Navigation

Radare2 is cursor-based. Every command operates at the current **seek address**.

| Command | Description |
|---|---|
| `s main` | Seek to symbol `main` |
| `s 0x401000` | Seek to address |
| `s ..` | Go back (undo seek) |
| `s+10` / `s-10` | Seek relative |
| `?` | Global help |
| `q` | Quit |

---

## Analysis Commands

```bash
aa        # analyze all (basic)
aaa       # analyze all + extras (same as -A flag)
aab       # analyze basic blocks
aar       # analyze references
aac       # analyze function calls
```

Run these if you opened without `-A`:
```
[0x00000000]> aaa
```

---

## Disassembly & Decompilation

```bash
pdf             # print disassembly of current function
pdf @ main      # disassembly of function 'main'
pdf @ 0x401000  # disassembly at address
pdc             # pseudo-C decompilation of current function
pdg             # Ghidra decompiler (requires r2ghidra plugin)
p8 32           # print 32 raw bytes as hex
px 64           # hexdump 64 bytes
```

---

## Functions

```bash
afl             # list all functions
afl~main        # filter list (grep-like ~)
aflc            # count functions
afn newname     # rename current function
afvn old new    # rename a variable inside function
af @ 0x401000   # analyze function at address
```

---

## Imports, Exports, Strings

```bash
ii              # list imports
iE              # list exports
iz              # strings in data section
izz             # all strings in binary
izz~password    # filter strings containing "password"
```

---

## Cross-References (Xrefs)

```bash
axt 0x401000    # find references TO this address (callers)
axf 0x401000    # find references FROM this address (callees)
axt @ sym.puts  # who calls puts?
```

---

## Flags & Symbols

Radare2 uses **flags** as named bookmarks for addresses.

```bash
f               # list all flags
f myvar @ 0x601020   # create a flag named myvar
f- myvar             # remove flag
fs              # list flag spaces (functions, strings, imports, etc.)
fs imports      # switch to imports flag space
```

---

## Searching

```bash
/ password          # search for string in memory/binary
/x 4889e5           # search for byte pattern (hex)
/a jmp rax          # search for instruction
e search.in=io.maps # search across all mapped regions
```

---

## Visual Mode

Press `V` to enter visual mode. Good for navigating disassembly interactively.

| Key | Action |
|---|---|
| `V` | Enter visual hex view |
| `p` | Cycle view modes (hex, disasm, strings…) |
| `v` (inside visual) | Visual Graph mode |
| `VV` | Directly open call graph |
| `q` | Exit visual mode |

Inside visual graph (`VV`):
- Arrow keys to move
- `hjkl` for vim-style navigation
- `g` to seek to a function

---

## Debugging

```bash
r2 -d ./binary          # start in debug mode
r2 -d -A ./binary       # debug + analyze

# Inside r2 debug session:
db 0x401000     # set breakpoint
db sym.main     # breakpoint at main
dc              # continue execution
ds              # step into
dso             # step over
dr              # show registers
dm              # show memory maps
dbt             # show backtrace
```

---

## Binary Info & Security Flags

```bash
i               # general binary info
iI              # more detailed info
i~pic           # check PIE
i~nx            # check NX (no-execute)
i~canary        # check stack canary
i~stripped      # check if stripped
rabin2 -I ./binary   # same info via rabin2 (outside r2)
```

---

## Patching

Open with `-w` for write mode:
```bash
r2 -w ./binary
```

Then:
```bash
wa nop          # write NOP at current seek
wx 9090         # write raw hex bytes
wao nop         # write NOP over current instruction
waf patch.asm   # write from assembly file
```

---

## Useful One-liners

```bash
# List all strings and filter for IPs
r2 -A -q -c "izz~[2]" ./binary

# Print disassembly of main and quit
r2 -A -q -c "pdf @ main" ./binary

# Show all calls to malloc
r2 -A -q -c "axt sym.imp.malloc" ./binary

# Export call graph as dot
r2 -A -q -c "agcd > callgraph.dot" ./binary
dot -Tpng callgraph.dot -o callgraph.png
```

---

## Config & Scripting

Persistent config lives in `~/.radare2rc`:
```bash
e asm.syntax=intel      # Intel syntax
e asm.comments=true     # show comments in disasm
e scr.color=2           # color output level
```

Run a script file inside r2:
```bash
. myscript.r2    # execute r2 script
```

r2pipe — control r2 from Python:
```python
import r2pipe
r2 = r2pipe.open("./binary", flags=["-A"])
print(r2.cmd("pdf @ main"))
r2.quit()
```

---

## Plugins Worth Knowing

| Plugin | Purpose |
|---|---|
| `r2ghidra` | Ghidra decompiler inside r2 (`pdg`) |
| `r2frida` | Dynamic instrumentation via Frida |
| `r2dec` | Alternative decompiler |
| `iaito` | Official GUI for radare2 |

Install plugins:
```bash
r2pm update
r2pm install r2ghidra
r2pm install r2dec
```

---

## AI-Assisted Workflow (this directory)

The `~/r2ai-workflow/` directory pairs radare2 with a local Ollama LLM for automated RE assistance. See `README.md` for full setup.

**Quick use:**

```bash
# Source aliases
source ~/r2ai-workflow/env.sh

# Interactive AI session on a binary
r2ai /path/to/binary

# Full automated report (imports + strings + top functions)
r2ai --full /path/to/binary

# One-shot: run any r2 command and get AI explanation
r2ai /path/to/binary --cmd "pdf @ main"

# Skip slow analysis phase on large binaries
r2ai --no-analysis /path/to/binary
```

Inside the REPL, after opening a binary:

```
r2ai> analyze main      # AI explanation of main()
r2ai> imports           # group imports by capability
r2ai> strings           # flag suspicious strings
r2ai> r2 afl            # run any raw r2 command
r2ai> what is this binary doing with the network?   # free-form question
r2ai> save report.md    # save session transcript
```

You can also use the macros directly from inside an r2 session:
```
[0x00000000]> . ~/r2ai-workflow/r2ai_plugin.r2   # load macros
[0x00401000]> $aif    # AI explain current function
[0x00000000]> $ais    # AI analyze strings
[0x00000000]> $aii    # AI analyze imports
```

---

## Cheatsheet Summary

```
Open          r2 -A ./bin
Navigate      s main  |  s 0xaddr  |  s..
Disassemble   pdf  |  pdf @ func
Decompile     pdc  |  pdg (r2ghidra)
Functions     afl  |  afn  |  af @
Strings       iz  |  izz  |  izz~keyword
Imports       ii
Xrefs         axt addr
Search        /string  |  /x bytes  |  /a instr
Visual        V  →  p to cycle  →  VV for graph
Debug         r2 -d  →  db  dc  ds  dr
Info/flags    i  |  iI  |  i~canary
Scripting     . script.r2  |  r2pipe (Python)
AI workflow   source ~/r2ai-workflow/env.sh  →  r2ai ./bin
```
