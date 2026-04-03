from corebytes.osint.virustotal import VirusTotal
from corebytes.config.env import Env

virustotal = VirusTotal(Env().get_env_key("VIRUSTOTAL_API_KEY"))


def test_connection():
    # ed229f3442f2d45f6fdd4f3a4c552c1c is a file hash of a real malware
    response = virustotal.get_response("ed229f3442f2d45f6fdd4f3a4c552c1c")
    assert (
        str(response)
        != "{'error': {'code': 'WrongCredentialsError', 'message': 'Wrong API key'}}"
    )
    print(response)
