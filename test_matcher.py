from vulnerability.matcher import extract_products


sample_results = [
    {
        "target": "127.0.0.1",
        "port": "5432",
        "protocol": "tcp",
        "service": "postgresql",
        "product": "PostgreSQL",
        "version": "15.2"
    },
    {
        "target": "127.0.0.1",
        "port": "445",
        "protocol": "tcp",
        "service": "microsoft-ds",
        "product": "unknown",
        "version": "unknown"
    }
]


products = extract_products(sample_results)

print(products)