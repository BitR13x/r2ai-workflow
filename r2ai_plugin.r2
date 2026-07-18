#!/usr/bin/env radare2 -i
# r2ai_plugin.r2 - load inside an r2 session with: . /home/kali/r2ai-workflow/r2ai_plugin.r2
# Adds aliases for quick AI queries during a session.
# Uses r2's pipe operator (|) to send command output to the AI script via stdin.

# Analyze current function -> AI
"$aif=pdc | python3 /home/kali/r2ai-workflow/r2ai_load.py --history 'Analyze this function. What does it do? Flag any security-relevant behavior, and then provide a clean, readable C code representation of the function with meaningful variable names.'"

# Analyze current function: Ghidra decompilation -> AI
"$aic=pdg | python3 /home/kali/r2ai-workflow/r2ai_load.py --history 'This is Ghidra decompilation output. Explain what the function does, rename variables/parameters with meaningful names, and flag any security concerns.'"

# Analyze current function: combined Ghidra + pseudocode -> AI
"$aifc=#!pipe python3 /home/kali/r2ai-workflow/r2ai_load.py --history --eval 'pdg' --eval 'pdc' 'Analyze this function using both decompilations. What does it do? Flag any security-relevant behavior.'"

# Recursive analysis: Analyze this function and everything it calls -> AI
"$aifr=#!pipe python3 /home/kali/r2ai-workflow/r2ai_load.py --history --recursive 'Analyze this function and all the functions it calls. What is the overarching logic?'"

# Deep analysis: Xrefs + Recursive decompilation -> AI
"$aifd=#!pipe python3 /home/kali/r2ai-workflow/r2ai_load.py --history --deep 'Perform a deep analysis of this function, considering its cross-references (who calls it and what it calls) as well as the decompilation of the functions it calls. Explain the complete context.'"

# Return clean, readable C code of the function -> AI
"$aicf=pdg | python3 /home/kali/r2ai-workflow/r2ai_load.py --raw-c 'Rewrite this Ghidra decompilation into clean, readable C code. It does not need to be perfectly compilable without headers, but should remove Ghidra-specific types (undefined8, etc.) and be highly readable. Output ONLY the raw C code block, no markdown, no explanations.'"

# Return clean, readable C code of the entire binary -> AI
"$aiC=pdg @@f | python3 /home/kali/r2ai-workflow/r2ai_load.py --raw-c 'Rewrite all of these decompiled functions into clean, readable C code representing the program. It does not need to be perfectly compilable without headers. Output ONLY the raw C code block, no markdown, no explanations.'"

# Analyze strings -> AI
"$ais=izz | python3 /home/kali/r2ai-workflow/r2ai_load.py --history 'Categorize these strings. Highlight anything suspicious, like C2 addresses, crypto keys, debug messages, or credentials.'"

# Analyze imports -> AI
"$aii=#!pipe python3 /home/kali/r2ai-workflow/r2ai_load.py --history --eval 'ij~os' --eval 'ii' 'Group these imports by capability (network, crypto, file I/O, process injection, anti-debug, etc.) and describe what the binary likely does.'"

# Analyze vulnerabilities in Ghidra decompilation -> AI
"$aiv=pdg | python3 /home/kali/r2ai-workflow/r2ai_load.py --history 'Audit this Ghidra decompiled C code for vulnerabilities. Focus on buffer overflows, format string bugs, uninitialized variables, and logic flaws. Be highly specific.'"

# Auto-Rename variables based on Ghidra decompilation -> AI (Returns r2 commands)
"$air=pdg | python3 /home/kali/r2ai-workflow/r2ai_load.py --quiet --raw-c --extract afvn 'You are an auto-renamer. Analyze this decompiled C code and return ONLY valid radare2 commands (afvn <new_name> <old_name>) to rename local variables to meaningful names. Do not include any explanations or markdown blocks.' > /tmp/r2ai_rename.r2 ; . /tmp/r2ai_rename.r2"

# Analyze a single assembly basic block -> AI
"$aib=pdb | python3 /home/kali/r2ai-workflow/r2ai_load.py --history 'Analyze this single assembly basic block. What does this specific chunk of code do? Don't worry about the rest of the function.'"

# Generate a YARA rule for the current function -> AI
"$aiy=#!pipe python3 /home/kali/r2ai-workflow/r2ai_load.py --history --eval 'px 64' --eval 'pdc' 'Write a robust YARA rule to detect this function based on the provided bytecode and logic. Include string/byte patterns and conditions.'"

# Analyze a hexdump of data -> AI
"$aid=px | python3 /home/kali/r2ai-workflow/r2ai_load.py --history 'Analyze this hexdump. Does this look like a known file format, a specific C structure, shellcode, or encrypted data? Why?'"

# Analyze data, find its boundaries, and output the command to carve it to disk
"$aicut=px 512 | python3 /home/kali/r2ai-workflow/r2ai_load.py --quiet --raw-c --extract wtf 'You are a data extraction tool. Analyze this hexdump and find the logical end of the embedded data (shellcode, struct, or file). Return ONLY the radare2 command to carve it out: wtf extracted_payload.bin <size>. Output nothing else.' > /tmp/r2ai_cut.r2 ; . /tmp/r2ai_cut.r2"

# Binary summary banner - uses R2_FILE env var set by r2 for child processes
# Only spawns Python if the file size is > 0 (fast shell check prevents overhead on empty sessions)
"$r2banner=!sh -c '[ \"${R2_SIZE:-0}\" -gt 0 ] && python3 /home/kali/r2ai-workflow/r2ai_banner.py || true'"
