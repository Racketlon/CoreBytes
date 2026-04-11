import socket

class Network:
    def __init__(self):
        pass
    
    def check_internet(self):
        try:
            socket.setdefaulttimeout(2)
            socket.create_connection(("8.8.8.8", 53))  # Google DNS
            return True
        except OSError:
            return False
