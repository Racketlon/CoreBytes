from corebytes.core.engine import Engine
from corebytes.analysis.static.ioc_extractor import IOCResult

engine = Engine()

MALWARE = "/tmp/test_3.exe"


def test_osint():
    result = engine.osint(MALWARE)
    print(f"\n{result}")


def test_static_malware_analysis():
    result = engine.static_malware_analysis(MALWARE)
    if isinstance(result, IOCResult):
        for ioc in result.socket_structures:
            print(ioc)
