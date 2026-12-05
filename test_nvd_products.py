from vulnerability.nvd_client import search_cves

keyword = "Microsoft HTTPAPI"

print("Searching NVD for:", keyword)

results = search_cves(keyword, max_results=5)

print("\nRecords returned:", len(results))

for item in results:
    cve = item.get("cve", {})

    print("\nCVE ID:", cve.get("id"))

    descriptions = cve.get("descriptions", [])

    for description in descriptions:
        if description.get("lang") == "en":
            print("Description:", description.get("value"))
            break