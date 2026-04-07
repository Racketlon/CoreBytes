from corebytes.utils.hashing import Hashing


def test_hash():
    # A random file to check if its hash file is calculated correctly
    assert Hashing().get_md5_hash("/tmp/test.exe") == "5b1b35ffaf15e35555a461e5369587d5"
