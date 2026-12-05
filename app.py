
from flask import Flask, render_template, redirect, url_for, request, flash
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash
from flask_wtf.csrf import CSRFProtect, generate_csrf
import json
import time
from extensions import db, login_manager
from models import User, Scan , VulnerabilityFinding
from recon.validator import validate_target
from recon.scanner import run_nmap_scan
from recon.parser import parse_nmap_results
from recon.assessment import assess_services
from vulnerability.nvd_client import search_cves
from vulnerability.matcher import extract_products
from vulnerability.analyzer import analyze_cves
app = Flask(__name__)

app.config["SECRET_KEY"] = "change-this-development-secret-key"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///raven.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

# Initialize CSRF protection
csrf = CSRFProtect()
csrf.init_app(app)

# Make csrf_token() available inside all HTML templates
app.jinja_env.globals["csrf_token"] = generate_csrf

# Initialize database
db.init_app(app)

# Initialize Flask Login
login_manager.init_app(app)
login_manager.login_view = "login"


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


with app.app_context():
    db.create_all()



@app.route("/")
def index():

    if current_user.is_authenticated:

        if current_user.is_admin:
            return redirect(url_for("admin_dashboard"))

        return redirect(url_for("dashboard"))

    return render_template("index.html")



@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("All fields are required.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("register"))

        existing_user = User.query.filter(
            (User.username == username) | (User.email == email)
        ).first()

        if existing_user:
            flash("Username or email already exists.")
            return redirect(url_for("register"))

        new_user = User(
            username=username,
            email=email,
            is_admin=False
        )

        new_user.set_password(password)

        db.session.add(new_user)
        db.session.commit()

        flash("Registration successful. Please log in.")

        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        if current_user.is_admin:
            return redirect(url_for("admin_dashboard"))
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()

        if user and not user.is_admin and user.check_password(password):

            login_user(user)

            return redirect(url_for("dashboard"))

        flash("Invalid user credentials.")

    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():

    if current_user.is_admin:
        return redirect(url_for("admin_dashboard"))

    return render_template("dashboard.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():

    if current_user.is_admin:
        return redirect(url_for("admin_dashboard"))

    logout_user()

    flash("You have logged out successfully.")

    return redirect(url_for("index"))


@app.route("/scan", methods=["GET", "POST"])
@login_required
def new_scan():

    if current_user.is_admin:
        return redirect(url_for("admin_dashboard"))

    if request.method == "POST":

        target_input = request.form.get("target", "")

        try:

            target = validate_target(target_input)

            xml_data = run_nmap_scan(target)

            scan_results = parse_nmap_results(xml_data)

            observations = assess_services(scan_results)

            new_record = Scan(
                user_id=current_user.id,
                target=target,
                status="Completed",
                open_ports_count=len(scan_results),
                results_json=json.dumps(scan_results),
                observations_json=json.dumps(observations)
            )

            db.session.add(new_record)
            db.session.commit()

            return render_template(
                "scan.html",
                scan=new_record,
                scan_results=scan_results,
                observations=observations
            )

        except (ValueError, FileNotFoundError, RuntimeError) as error:

            db.session.rollback()

            return render_template(
                "scan.html",
                error=str(error)
            )

    return render_template("scan.html")


@app.route("/scan/history")
@login_required
def scan_history():

    if current_user.is_admin:
        return redirect(url_for("admin_dashboard"))

    scans = Scan.query.filter_by(
        user_id=current_user.id
    ).order_by(
        Scan.created_at.desc()
    ).all()

    return render_template(
        "scan_history.html",
        scans=scans
    )


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():

    if current_user.is_authenticated:
        if current_user.is_admin:
            return redirect(url_for("admin_dashboard"))
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        admin = User.query.filter_by(
            username=username,
            is_admin=True
        ).first()

        if admin and admin.check_password(password):

            login_user(admin)

            return redirect(url_for("admin_dashboard"))

        flash("Invalid admin credentials.")

    return render_template("admin_login.html")



@app.route("/admin/dashboard")
@login_required
def admin_dashboard():

    if not current_user.is_admin:
        flash("You are not authorized to access the admin dashboard.", "danger")
        return redirect(url_for("index"))

    users = User.query.filter_by(is_admin=False).order_by(User.id.desc()).all()

    total_users = len(users)

    return render_template(
        "admin_dashboard.html",
        users=users,
        total_users=total_users
    )


@app.route("/admin/logout", methods=["POST"])
@login_required
def admin_logout():

    if not current_user.is_admin:
        return redirect(url_for("dashboard"))

    logout_user()

    flash("Admin logged out successfully.")

    return redirect(url_for("admin_login"))

@app.route("/scan/<int:scan_id>/vulnerabilities")
@login_required
def scan_vulnerabilities(scan_id):

    if current_user.is_admin:
        return redirect(url_for("admin_dashboard"))

    scan = Scan.query.filter_by(
        id=scan_id,
        user_id=current_user.id
    ).first_or_404()

    scan_results = json.loads(scan.results_json)

    products = extract_products(scan_results)

    findings = []

    try:
        for index, product_info in enumerate(products):

            if index > 0:
                time.sleep(6)

            cve_records = search_cves(
                product_info["search_keyword"],
                max_results=5
            )

            analyzed_findings = analyze_cves(
                cve_records,
                product_info
            )

            findings.extend(analyzed_findings)

        # Remove duplicate findings
        unique_findings = {}

        for finding in findings:
            key = (
                finding["cve_id"],
                finding["product"],
                finding["version"]
            )

            unique_findings[key] = finding

        findings = list(unique_findings.values())

        # Save findings in the database
        for finding in findings:

            existing = VulnerabilityFinding.query.filter_by(
                scan_id=scan.id,
                cve_id=finding["cve_id"],
                product=finding["product"],
                version=finding["version"]
            ).first()

            if existing:
                continue

            new_finding = VulnerabilityFinding(
                scan_id=scan.id,
                cve_id=finding["cve_id"],
                product=finding["product"],
                version=finding["version"],
                port=finding["port"],
                description=finding["description"],
                cvss_score=finding["cvss_score"],
                severity=finding["severity"],
                source_url=finding["source_url"]
            )

            db.session.add(new_finding)

        db.session.commit()

    except RuntimeError as error:

        db.session.rollback()

        return render_template(
            "vulnerabilities.html",
            scan=scan,
            findings=[],
            error=str(error)
        )

    saved_findings = VulnerabilityFinding.query.filter_by(
        scan_id=scan.id
    ).order_by(
        VulnerabilityFinding.cvss_score.desc()
    ).all()

    return render_template(
        "vulnerabilities.html",
        scan=scan,
        findings=saved_findings
    )
@app.route("/vulnerability/finding/<int:finding_id>")
@login_required
def vulnerability_detail(finding_id):

    if current_user.is_admin:
        return redirect(url_for("admin_dashboard"))

    finding = VulnerabilityFinding.query.get_or_404(
        finding_id
    )

    scan = Scan.query.filter_by(
        id=finding.scan_id,
        user_id=current_user.id
    ).first_or_404()

    return render_template(
        "vulnerability_detail.html",
        finding=finding,
        scan=scan
    )

if __name__ == "__main__":
    with app.app_context():
        db.create_all()

    app.run(debug=True)
