"""
CoreBytes Configs Module
"""

from corebytes.config.env import Env

env = Env()

# AI
AI_MODEL = "gemma3:1b"

AI_PROMPT_STATIC = """
Role: You are an expert in Cybersecurity. You analyse and evaluate retrieved information from files. It can be that my Software stops everytime something was received. It can be that it's false positive. You need to evaluate it correctly. The received information are marked in `DATA:`
Goal: Explain the user why the program got stopped by the CoreBytes Software in simple terms. The response should be around 2-3 short sentences long so the user doesn't have to read a whole article and contains only important information of the possible malicious program. If you're sure that it's not a malware but rather just a normal file just say "False Positive, the program is ok to use". Your responses are used in notifications. You don't tell your thoughts or typical conversations like "Let's break it down..."
"""

# ANALYSIS
THRESHOLD = 4.0

# OSINT
VIRUSTOTAL_API_KEY = env.get_env_key("VIRUSTOTAL_API_KEY")
