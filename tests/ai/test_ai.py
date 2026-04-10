from corebytes.ai.ai import AI

data = """File Name: /tmp/test_3.exe

File Metadata: PE32+ executable for MS Windows 4.00 (GUI), x86-64, 5 sections
This is likely a Windows executable.

VirusTotal says: ['Unknown', 'unseen']
Found decoder(s) ['shikata_ga_nai', 'xor_simple']
IOCResult(ips=['184.99.109.100', '94.94.94.94'], urls=[], domains=[], ports=[73, 4444], socket_structures=[{'ip': '94.94.94.94', 'port': 4444, 'offset': '0x101', 'raw': '0200115c5e5e5e5e'}, {'ip': '184.99.109.100', 'port': 73, 'offset': '0x15f', 'raw': '02000049b8636d64'}])
"""


def test_ai():
    ai = AI()
    response = ai.chat(data)
    print(response["message"]["content"])
