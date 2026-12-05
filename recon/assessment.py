
def assess_services(scan_results):

    observations = []

    for item in scan_results:

        port = item.get("port")
        service = item.get("service", "").lower()

        if port == "23" or service == "telnet":

            observations.append({
                "service": "Telnet",
                "port": port,
                "message": (
                    "Telnet may transmit information without encryption. "
                    "Review whether this service is necessary."
                )
            })

        elif port == "21" or service == "ftp":

            observations.append({
                "service": "FTP",
                "port": port,
                "message": (
                    "FTP may transmit credentials without encryption. "
                    "Review the configuration and consider secure alternatives."
                )
            })

        elif port == "445":

            observations.append({
                "service": "SMB",
                "port": port,
                "message": (
                    "SMB is accessible. Restrict access to trusted networks "
                    "and review its configuration."
                )
            })

        elif port == "3389":

            observations.append({
                "service": "Remote Desktop",
                "port": port,
                "message": (
                    "Remote Desktop is accessible. Review network restrictions "
                    "and authentication settings."
                )
            })

    return observations
