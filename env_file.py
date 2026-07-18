import os
import sys
from ollama import Client
from openai import OpenAI

# ── Configuration ────────────────────────────────────────────────────────────

OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
DEFAULT_MODEL = os.environ.get("R2AI_MODEL", "qwen2.5-coder:7b")  # best for code/RE tasks from your list

# ── NVIDIA NIM configuration ─────────────────────────────────────────────────
NVIDIA_API_KEY  = os.environ.get("NVIDIA_API_KEY", "")
NVIDIA_BASE_URL = os.environ.get("NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1")
NVIDIA_MODEL    = os.environ.get("NVIDIA_MODEL", "qwen/qwen3.5-397b-a17b")

SYSTEM_PROMPT = """You are an expert reverse engineer.
Analyze the provided radare2 output (disassembly, pseudocode, or decompiled C).
- State the function's purpose in one sentence first
- List key behaviors: crypto, network, file I/O, anti-debug, injection, etc.
- Rename obfuscated variables/functions with better names
- Flag security-relevant behavior explicitly
- End with 2-3 suggested follow-up radare2 commands
Use markdown. Be precise, not verbose."""

def call_nvidia(prompt: str, context: str, model: str = None, stream: bool = False, history: list = None, system: str = None) -> str:
    if not NVIDIA_API_KEY:
        raise RuntimeError("NVIDIA_API_KEY is not set.")
    client = OpenAI(base_url=NVIDIA_BASE_URL, api_key=NVIDIA_API_KEY)
    messages = [{"role": "system", "content": system or SYSTEM_PROMPT}]
    if history:
        messages.extend(history)
    messages.append({"role": "user", "content": f"{context}\n\n{prompt}".strip() if context else prompt.strip()})

    response = client.chat.completions.create(
        model=model or NVIDIA_MODEL,
        messages=messages,
        max_tokens=16384,
        temperature=0.6,
        top_p=0.95,
        stream=stream,
    )

    if stream:
        full_text = []
        for chunk in response:
            content = chunk.choices[0].delta.content
            if content:
                sys.stdout.write(content)
                sys.stdout.flush()
                full_text.append(content)
        sys.stdout.write("\n")
        return "".join(full_text)
    else:
        return response.choices[0].message.content


def call_ollama(prompt: str, context: str, model: str = None, host: str = None, stream: bool = False, history: list = None, system: str = None) -> str:
    client = Client(host=host or OLLAMA_HOST)
    messages = [{"role": "system", "content": system or SYSTEM_PROMPT}]
    if history:
        messages.extend(history)
    messages.append({"role": "user", "content": f"{context}\n\n{prompt}".strip() if context else prompt.strip()})
    
    if stream:
        response = client.chat(model=model or DEFAULT_MODEL, messages=messages, stream=True)
        full_text = []
        for chunk in response:
            content = chunk.message.content
            sys.stdout.write(content)
            sys.stdout.flush()
            full_text.append(content)
        sys.stdout.write("\n")
        return "".join(full_text)
    else:
        resp = client.chat(model=model or DEFAULT_MODEL, messages=messages, stream=False)
        return resp.message.content
