from corebytes.osint.virustotal import VirusTotal
from corebytes.config.env import Env
from corebytes.utils.hashing import Hashing

virustotal = VirusTotal(Env().get_env_key("VIRUSTOTAL_API_KEY"))
hashing = Hashing()


def test_knwon_malware():
    # ed229f3442f2d45f6fdd4f3a4c552c1c is a file hash of a real malware
    response = virustotal.get_response("ed229f3442f2d45f6fdd4f3a4c552c1c")
    assert (
        str(response)
        != "{'error': {'code': 'WrongCredentialsError', 'message': 'Wrong API key'}}"
    )
    print(f"\nKnown malware: {response}")


def test_created_malware():
    file_hash = hashing.get_md5_hash("/tmp/test.exe")
    response = virustotal.get_response(file_hash)
    assert (
        str(response)
        != "{'error': {'code': 'WrongCredentialsError', 'message': 'Wrong API key'}}"
    )
    print(f"\nCreated malware: {response}")
