from corebytes.utils.hashing import get_md5_hash


def test_hash():
    # A random file to check if its hash file is calculated correctly
    assert get_md5_hash("/tmp/test.txt") == "fa6e2393ca5f22ec7d5221070790be09"
