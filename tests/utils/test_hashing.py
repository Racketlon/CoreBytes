from corebytes.utils.hashing import Hashing

file = "/tmp/test.exe"


def test_md5_hash():
    # A random file to check if its hash file is calculated correctly
    assert Hashing().get_md5_hash(file) == "5b1b35ffaf15e35555a461e5369587d5"


def test_sha256_hash():
    # A random file to check if its hash file is calculated correctly
    assert (
        Hashing().get_sha256_sum(file)
        == "d7508c8e945ca7bd6f98a82c401479c666de9fcf9376ff18b1954a32e307777e"
    )
