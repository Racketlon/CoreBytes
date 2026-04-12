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
# STATIC
THRESHOLD = 4.0

# DYNAMIC
HYBRID_ANALYSIS_API_KEY = env.get_env_key("HYBRID_ANALYSIS_API_KEY")
HYBRID_ANALYSIS_BASE_URL = "https://hybrid-analysis.com/api/v2/"
HYBRID_ANALYSIS_ENVIRONMENTS = {
    100: "Windows 7 32 bit",
    110: "Windows 7 32 bit (HWP Support)",
    120: "Windows 7 64 bit",
    140: "Windows 11 64 bit",
    160: "Windows 10 64 bit",
    200: "Android Static Analysis",
    330: "Linux (Ubuntu 24.04, 64 bit)",
}
HYBRID_ANALYSIS_CHECK_INTERVAL = 5  # seconds
HYBRID_ANALYSIS_MAX_WAIT_TIME = 180  # 3 minutes

# OSINT
VIRUSTOTAL_API_KEY = env.get_env_key("VIRUSTOTAL_API_KEY")
