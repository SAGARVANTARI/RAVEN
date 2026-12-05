from app import app
from models import Scan
import json
from vulnerability.matcher import extract_products

with app.app_context():

    scan = Scan.query.order_by(Scan.id.desc()).first()

    if scan is None:
        print("No scan records found.")
    else:
        print("Target:", scan.target)

        scan_results = json.loads(scan.results_json)

        print("\nRaw Nmap Results:")
        print(scan_results)

        products = extract_products(scan_results)

        print("\nExtracted Products:")
        print(products)

        print("\nNumber of identified products:", len(products))