# r2ai-workflow

Reverse engineering AI assistant: **radare2 + Ollama** (`qwen2.5-coder:7b` by default).

Two modes:
1. **Native r2ai plugin / r2ai_load.py** — commands inside radare2, zero setup
2. **r2ai.py REPL** — richer Python-based interactive session with conversation history

---

## Quick Start

### Option 1 — Native r2ai plugin (inside r2) / r2ai_load

The plugin is already configured in `~/.radare2rc`. Just open r2 and use:

```bash
r2 -A /path/to/binary
```

Inside r2 session:
```
[0x00000000]> s main        # seek to function
[0x00400100]> r2ai -d       # decompile + AI explanation
[0x00400100]> r2ai -dr      # decompile recursively
[0x00400100]> r2ai "what does this function do?"
[0x00400100]> r2ai -q vuln  # run predefined 'vuln' prompt
----
[0x00400100]> $             # list aliases
[0x00400100]> $aif          # let the model analyse function
```


List available predefined prompts:
```
[0x00000000]> r2ai -qj
```

---

### Option 2 — r2ai.py interactive REPL

```bash
# Source aliases (or add to ~/.bashrc)
source ~/r2ai-workflow/env.sh

# Interactive session
r2ai /path/to/binary

# Full automated report
r2ai --full /path/to/binary

# One-shot command
r2ai /path/to/binary --cmd "pdf @main"

# Skip analysis phase (faster for large binaries)
r2ai --no-analysis /path/to/binary
```

#### REPL commands

| Command | Description |
|---|---|
| `analyze [addr]` | AI analysis of function (default: main) |
| `imports` | AI analysis of imports by capability |
| `strings` | AI analysis of strings |
| `full` | Full automated report |
| `r2 <cmd>` | Run any radare2 command |
| `info` | Binary summary (arch, security flags, etc.) |
| `funcs` | List all functions |
| `model <name>` | Switch Ollama model mid-session |
| `reset` | Clear conversation history |
| `save [file]` | Save markdown transcript |
| `quit` | Exit |
| *(anything else)* | Free-form AI question about the binary |

---

## Configuration

`env_file.py`, `env.sh` and `.radare2rc`

### Available models

| Model | Best for |
|---|---|
| `qwen2.5-coder:7b` | **Default** — code analysis, RE tasks |
| `qwen3:4b` | Fast reasoning |


#### NVIDIA models

| Model | Best for |
|---|---|
| `qwen/qwen3.5-397b-a17b` | **Default** — code analysis, RE tasks |
| `qwen/qwen3.5-122b-a10b` | Fast reasoning |

Currently best is Kimi 2.6, but not available at the time of writing this.

---

## Files

```
~/r2ai-workflow/
├── r2ai.py          # main Python REPL
├── r2ai_load.py     # in-session pipe helper
├── r2ai             # shell wrapper
└── env.sh           # source for aliases and vars

~/.radare2rc         # auto-loads Ollama config for r2ai plugin
~/.config/r2ai/
└── decai.txt        # r2ai plugin config (api, model, baseurl)
```
