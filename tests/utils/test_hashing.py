from src.corebytes.utils.hashing import get_md5_hash


def test_hash():
    assert get_md5_hash("/tmp/tmp.0GZDJRnPyY") == "c23d4264f81ddddec58e4393ec2178cd"
