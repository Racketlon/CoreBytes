from corebytes.utils.hashing import get_md5_hash


def test_hash():
    # A random file to check if its hash file is calculated correctly
    assert get_md5_hash("/tmp/test.exe") == "5b1b35ffaf15e35555a461e5369587d5"
