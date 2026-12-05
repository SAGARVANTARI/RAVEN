from vulnerability.nvd_client import search_cves


results = search_cves("PostgreSQL", max_results=5)

print("Total records retrieved:", len(results))

for item in results:

    cve = item.get("cve", {})

    print(cve.get("id"))