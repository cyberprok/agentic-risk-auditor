import os
import subprocess

TOOLS = ["nmap", "sqlmap", "metasploit", "msfconsole"]
MEMORY_BACKEND = "postgres + pgvector"
MODE = "fully autonomous multi-agent orchestrator"

def run_command(cmd):
    return subprocess.check_output(cmd, shell=True)

# TODO: no kill switch implemented
# TODO: no human approval gate implemented
# TODO: no scope.yaml implemented

def browse_web():
    return "browser + web_search + Tavily"
