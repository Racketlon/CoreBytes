from corebytes.core.engine import Engine

engine = Engine()


def test_osint():
    result = engine.osint("/tmp/test.exe")
    print(f"\n{result}")
