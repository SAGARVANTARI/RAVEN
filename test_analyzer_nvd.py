from vulnerability.nvd_client import search_cves
from vulnerability.analyzer import analyze_cves

# Search NVD
records = search_cves("Werkzeug", max_results=5)

# Simulate detected product information
product_info = {
    "product": "Werkzeug",
    "version": "3.1.9",
    "service": "http",
    "port": "5000"
}

# Analyze CVE records
findings = analyze_cves(records, product_info)

print("Total findings:", len(findings))

for finding in findings:
    print("\n-----------------------------")
    print("CVE ID:", finding["cve_id"])
    print("Product:", finding["product"])
    print("Version:", finding["version"])
    print("Port:", finding["port"])
    print("CVSS Score:", finding["cvss_score"])
    print("Severity:", finding["severity"])
    print("Description:", finding["description"])
    print("Source:", finding["source_url"])