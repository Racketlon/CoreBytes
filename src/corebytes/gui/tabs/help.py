"""
Help tab: short, plain-language usage guidance.
"""

from PySide6.QtWidgets import QTextBrowser, QVBoxLayout, QWidget


class HelpTab(QWidget):
    """
    A short guide; the shipped docs remain the deep reference.



    """

    def __init__(self):
        """ """
        super().__init__()
        layout = QVBoxLayout(self)
        text = QTextBrowser()
        # Open links in the system browser; otherwise QTextBrowser navigates
        # itself to the URL and leaves the user on an empty page.
        text.setOpenExternalLinks(True)
        text.setHtml(
            "<h2>Using CoreBytes</h2>"
            "<ol>"
            "<li>Choose a PE or ELF file on the Home tab.</li>"
            "<li>Run analysis. Static checks are local; reputation stages "
            "need internet and a key.</li>"
            "<li>Read the verdict. If you still want to observe the file, "
            "press <b>Run in sandbox</b> and confirm the shown policy.</li>"
            "<li>Use Processes to inspect or stop detached runs.</li>"
            "<li>Use AI Investigation to ask what a behaviour means.</li>"
            "</ol>"
            "<h2>API keys (optional)</h2>"
            "<p>Reputation and cloud-sandbox stages need internet and a free "
            "API key. Leave a field empty to keep the current value. Enter "
            "the keys on the <b>Settings</b> tab; they are stored in "
            "<code>~/.corebytes/.env</code> (the same file the CLI uses with "
            "<code>corebytes --setup</code>), so the GUI and CLI share them.</p>"
            "<ol>"
            "<li><b>VirusTotal</b> — create an account at "
            "<a href='https://www.virustotal.com/gui/join-us'>virustotal.com/gui/join-us</a>, "
            "then copy your key from "
            "<a href='https://www.virustotal.com/gui/my-apikey'>virustotal.com/gui/my-apikey</a> "
            "into the VirusTotal field.</li>"
            "<li><b>Hybrid Analysis</b> — create an account at "
            "<a href='https://www.hybrid-analysis.com/login'>hybrid-analysis.com/login</a>, "
            "then copy the API key from your profile at "
            "<a href='https://hybrid-analysis.com/profile#api-key'>hybrid-analysis.com/profile#api-key</a> "
            "into the Hybrid Analysis field.</li>"
            "<li><b>Ollama</b> — for AI verdicts and Investigation install "
            "Ollama and pull the model: <code>ollama pull gemma3:1b</code>. "
            "The MSI installs Ollama and the model automatically.</li>"
            "</ol>"
            "<p>The sandbox always asks before it runs something. Closing "
            "the window keeps CoreBytes in the system tray; quit from the "
            "tray menu.</p>"
        )
        layout.addWidget(text)
