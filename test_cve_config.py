from vulnerability.nvd_client import search_cves
import json

records = search_cves("Werkzeug", max_results=5)

for record in records:
    cve = record.get("cve", {})

    print("\n================================")
    print("CVE:", cve.get("id"))

    configurations = cve.get("configurations", [])

    if configurations:
        print(json.dumps(configurations, indent=4))
    else:
        print("No configuration data available.")