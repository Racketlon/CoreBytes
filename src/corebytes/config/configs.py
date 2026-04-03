"""
CoreBytes Configs Module
"""

from corebytes.config.env import Env

env = Env()


# OSINT
VIRUSTOTAL_API_KEY = env.get_env_key("VIRUSTOTAL_API_KEY")
