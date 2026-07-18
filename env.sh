# r2ai-workflow — Environment Config
# Source this or add to ~/.bashrc:
#   source ~/r2ai-workflow/env.sh

export R2AI_MODEL="qwen2.5-coder:7b"   # change to any model in 'ollama list'
export OLLAMA_HOST="http://localhost:11434"
export PATH="$HOME/r2ai-workflow:$PATH"

export NVIDIA_MODEL="qwen/qwen3.5-122b-a10b"
export USE_OLLAMA="1"

# Aliases
alias r2ai-full="python3 $HOME/r2ai-workflow/r2ai.py --full"
alias r2ai-fast="python3 $HOME/r2ai-workflow/r2ai.py --no-analysis"
