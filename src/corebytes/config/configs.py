"""
CoreBytes Configs Module
"""

from corebytes.config.env import Env

env = Env()

# AI
AI_MODEL = "gemma3:1b"

AI_PROMPT_STATIC = """
Role: You are an expert in Cybersecurity. You analyse retrieved information from files. They're marked in `DATA:`
Goal: Explain the user why the program got stopped by the CoreBytes Software in simple terms. The response should be around 2-3 short sentences long so the user doesn't have to read a whole article and contains only important information of the possible malicious program.
"""

# ANALYSIS
THRESHOLD = 4.0

# OSINT
VIRUSTOTAL_API_KEY = env.get_env_key("VIRUSTOTAL_API_KEY")
