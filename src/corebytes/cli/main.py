#!/usr/bin/env python3
"""
CoreBytes CLI Main
"""

import argparse
import sys

from corebytes.ai.ai import AI
from corebytes.core.engine import Engine


ai = AI()
engine = Engine()
data = []


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input")
    args = parser.parse_args()

    try:
        # Data section for AI
        # Basic information of the file
        data.append(f"File name: {args.input}")

        # Osint outputs
        osint = engine.osint(args.input, ai=True)
        data.append(f"OSINT (VirusTotal): {osint}")

        if osint[0] not in ["Clean", "Unknown"]:
            print("STOPPED AT OSINT")
            response = ai.chat(data)
            print(response["message"]["content"])
            sys.exit()

        # Static Malware Analysis
        static_malware_analysis = engine.static_malware_analysis(args.input, ai=True)
        sections = []
        for section in static_malware_analysis:
            if len(section) >= 2:
                sections.append(f"{list(section)[0]}\t{list(section)[1]}")
            else:
                sections.append(f"{list(section)[0]}")
        data.append(f"Static Malware Analysis: {sections}")

        if static_malware_analysis:
            print("STOPPED AT STATIC MALWARE ANALYSIS")
            response = ai.chat(data)
            print(response["message"]["content"])
            sys.exit()

    except Exception as e:
        print(f"[-] Error: {e}")


if __name__ == "__main__":
    main()
