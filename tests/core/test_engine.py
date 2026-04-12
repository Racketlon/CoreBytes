from corebytes.core.engine import Engine

engine = Engine()

MALWARE = "/tmp/test_3.exe"


def test_osint():
    result = engine.osint(MALWARE)
    print(f"\n{result}")


def test_static_malware_analysis():
    result = engine.static_malware_analysis(MALWARE)
    print(result)


def test_dynamic_malware_analysis():
    result = engine.dynamic_malware_analysis(MALWARE, testing=True, fixed_id=140)
    print(result)
