
import xml.etree.ElementTree as ET


def parse_nmap_results(xml_data):

    try:
        root = ET.fromstring(xml_data)

    except ET.ParseError:
        raise ValueError("Unable to read Nmap XML results.")

    scan_results = []

    for host in root.findall("host"):

        address_element = host.find("address")

        if address_element is None:
            continue

        target_ip = address_element.get("addr")

        ports_element = host.find("ports")

        if ports_element is None:
            continue

        for port in ports_element.findall("port"):

            state_element = port.find("state")

            if state_element is None:
                continue

            if state_element.get("state") != "open":
                continue

            service_element = port.find("service")

            service_name = "unknown"
            product = "unknown"
            version = "unknown"

            if service_element is not None:

                service_name = service_element.get(
                    "name", "unknown"
                )

                product = service_element.get(
                    "product", "unknown"
                )

                version = service_element.get(
                    "version", "unknown"
                )

            scan_results.append({
                "target": target_ip,
                "port": port.get("portid"),
                "protocol": port.get("protocol"),
                "service": service_name,
                "product": product,
                "version": version
            })

    return scan_results
