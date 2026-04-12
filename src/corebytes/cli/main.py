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

    os_file_support = engine.check_os_file_support(args.input)

    if not os_file_support[0]:
        print(os_file_support[1])
        sys.exit()

    try:
        # Data section for AI
        # Basic information of the file
        data.append(f"File name: {args.input}")

        # Osint outputs
        osint = engine.osint(args.input, ai=True)
        data.append(f"OSINT (VirusTotal): {osint}")

        if len(osint) > 1:
            print("STOPPED AT OSINT")
            response = ai.chat(data)
            print(response["message"]["content"])
            sys.exit()

        # Static Malware Analysis
        static_malware_analysis = engine.static_malware_analysis(args.input, ai=True)
        if isinstance(static_malware_analysis, list):
            sections = []
            for section in static_malware_analysis:
                if len(section) >= 2:
                    sections.append(f"{list(section)[0]}\t{list(section)[1]}")
                else:
                    sections.append(f"{list(section)[0]}")
            data.append(f"Static Malware Analysis: {sections}")
        data.append(f"Static Malware Analysis: {static_malware_analysis}")

        # Dynamic Malware Analysis
        dynamic_malware_analysis = engine.dynamic_malware_analysis(args.input, ai=True)
        data.append(f"Dynamic Malware Analysis: {dynamic_malware_analysis}")

        if static_malware_analysis or dynamic_malware_analysis:
            print("STOPPED AT STATIC AND DYNAMIC MALWARE ANALYSIS")
            response = ai.chat(data)
            print(response["message"]["content"])
            sys.exit()

    except Exception as e:
        print(f"[-] Error: {e}")


if __name__ == "__main__":
    main()
