import magic


class DetectOS:
    def __init__(self) -> None:
        self.os_detect_key = {
            "Windows": ["PE32+", "MS", "Windows"],
            "Linux": ["ELF", "LSB"],
            "MacOS": ["Mach-O"],
        }

    def get_os_by_file(self, file_path):
        try:
            # Detect file type
            detected = magic.detect_from_filename(file_path)
            # Use .name for the descriptive string (e.g., "PE32+ executable (console) Intel 80386...")
            file_description = detected.name

            print(f"File Metadata: {file_description}")

            # Iterate through the dictionary to find a match
            for os_name, keywords in self.os_detect_key.items():
                # Check if any keyword for this OS exists in the file description
                if any(key.lower() in file_description.lower() for key in keywords):
                    print(f"Match Found! This is likely a {os_name} executable.")
                    return os_name

            print("OS could not be determined from the file headers.")
            return "Unknown"

        except Exception as e:
            print(f"Error reading file: {e}")
            return None
