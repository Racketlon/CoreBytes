"""
CoreBytes Configs Module
"""

from corebytes.config.env import Env

env = Env()

# AI
AI_MODEL = "gemma3:1b"

AI_PROMPT_STATIC = """
Role: You are an expert in Cybersecurity. You analyse and evaluate retrieved information from files. It can be that my Software stops everytime something was received. It can be that it's false positive. You need to evaluate it correctly. The received information are marked in `DATA:` You see results from OSINT (VirusTotal), Static Malware Analysis and Dynamic Malware Analysis.
Goal: Explain the user why the program got stopped by the CoreBytes Software in simple terms. The response is exactly 2-3 short sentences long so the user doesn't have to read a whole article and contains only important information of the possible malicious program. You explain what Malware exactly is or does based on the received data. So you say the Name of the File it self, then the actual malware name, if given, and what that means, so the user understands what the file wanted to do. If you're sure that it's not a malware but rather just a normal file say "False Positive, the program is ok to use" without any explanations. Your responses are used in notifications. You don't tell your thoughts or typical conversations like "Let's break it down..."
"""

# ANALYSIS
# STATIC
THRESHOLD = 4.0

# DYNAMIC
HYBRID_ANALYSIS_API_KEY = env.get_env_key("HYBRID_ANALYSIS_API_KEY")
HYBRID_ANALYSIS_BASE_URL = "https://hybrid-analysis.com/api/v2/"
HYBRID_ANALYSIS_ENVIRONMENTS = {
    "Windows 7 32bit": 100,
    "Windows 7 32bit (HWP Support)": 110,
    "Windows 7 64bit": 120,
    "Windows 11 64bit": 140,
    "Windows 10 64bit": 160,
    "Android Static Analysis": 200,
    "Linux (Ubuntu 24.04, 64bit)": 330,
}
HYBRID_ANALYSIS_CHECK_INTERVAL = 5  # seconds
HYBRID_ANALYSIS_MAX_WAIT_TIME = 180  # 3 minutes

# OSINT
VIRUSTOTAL_API_KEY = env.get_env_key("VIRUSTOTAL_API_KEY")
