
from flask import Flask, render_template, jsonify, send_file
from pathlib import Path
import json 
import subprocess
import sys

# ==========================================
# FLASK APPLICATION CONFIGURATION
# ==========================================

app = Flask(__name__)

# Project directory
BASE_DIR = Path(__file__).resolve().parent

# Report file locations
REPORT_DIR = BASE_DIR / "reports"

ALERT_FILE = REPORT_DIR / "security_alerts.json"
SUMMARY_FILE = REPORT_DIR / "scan_summary.json"
TIMELINE_FILE = REPORT_DIR / "traffic_timeline.json"
DETECTION_SCRIPT = BASE_DIR / "src" / "detection_engine.py"


# ==========================================
# HELPER FUNCTION: READ JSON FILE
# ==========================================

def read_json_file(file_path, default_value):

    if not file_path.exists():
        return default_value

    try:
        with open(file_path, "r", encoding="utf-8") as file:
            return json.load(file)

    except (json.JSONDecodeError, OSError) as error:
        raise ValueError(
            f"Unable to read {file_path.name}: {error}"
        )


# ==========================================
# ROUTE 1: DASHBOARD HOMEPAGE
# ==========================================

@app.route("/")
def home():

    return render_template("index.html")


# ==========================================
# ROUTE 2: DASHBOARD DATA API
# ==========================================

@app.route("/api/dashboard-data")
def dashboard_data():

    try:

        # Read security alerts
        alerts = read_json_file(ALERT_FILE, [])

        # Read packet analysis summary
        summary = read_json_file(SUMMARY_FILE, {})

        # Validate report structures
        if not isinstance(alerts, list):
            raise ValueError("Security alerts must be a JSON list.")

        if not isinstance(summary, dict):
            raise ValueError("Scan summary must be a JSON object.")

        # Calculate severity statistics
        high_count = sum(
            1 for alert in alerts
            if alert.get("severity") == "HIGH"
        )

        medium_count = sum(
            1 for alert in alerts
            if alert.get("severity") == "MEDIUM"
        )

        low_count = sum(
            1 for alert in alerts
            if alert.get("severity") == "LOW"
        )

        # Total packets analyzed
        total_packets = summary.get("total_packets", 0)

        # Send dashboard data to JavaScript
        return jsonify({

            "total_packets": total_packets,

            "total_alerts": len(alerts),

            "high_alerts": high_count,

            "medium_alerts": medium_count,

            "low_alerts": low_count,

            "alerts": alerts

        })

    except (ValueError, TypeError) as error:

        return jsonify({
            "error": str(error)
        }), 500


# ==========================================
# ROUTE 3: APPLICATION HEALTH CHECK
# ==========================================

@app.route("/api/health")
def health_check():

    return jsonify({
        "status": "online",
        "application": "Network Threat Detection",
        "backend": "Flask",
        "detection_engine": "Python + Scapy"
    })


@app.route("/api/traffic-timeline")
def traffic_timeline():
    try:
        timeline = read_json_file(TIMELINE_FILE, [])

        if not isinstance(timeline, list):
            raise ValueError("Traffic timeline must be a JSON list.")

        return jsonify(timeline)

    except (ValueError, TypeError) as error:
        return jsonify({"error": str(error)}), 500



@app.route("/api/run-detection", methods=["POST"])
def run_detection():

    if not DETECTION_SCRIPT.is_file():
        return jsonify({
            "success": False,
            "message": "Detection engine script not found."
        }), 404

    try:
        result = subprocess.run(
            [sys.executable, str(DETECTION_SCRIPT)],
            cwd=str(BASE_DIR),
            capture_output=True,
            text=True,
            timeout=120,
            check=False
        )

        if result.returncode != 0:
            app.logger.error(
                "Detection engine failed: %s",
                result.stderr
            )

            return jsonify({
                "success": False,
                "message": "Detection engine failed. Check server logs."
            }), 500

        return jsonify({
            "success": True,
            "message": "Detection completed successfully.",
            "output": result.stdout
        })

    except subprocess.TimeoutExpired:
        app.logger.error("Detection engine timed out.")

        return jsonify({
            "success": False,
            "message": "Detection timed out after 120 seconds."
        }), 504

    except OSError:
        app.logger.exception("Unable to execute detection engine.")

        return jsonify({
            "success": False,
            "message": "Unable to execute detection engine."
        }), 500

    
@app.route("/alerts")
def security_alerts_page():
    return render_template("alerts.html")

@app.route("/reports")
def reports_page():
    return render_template("reports.html")

@app.route("/api/reports/download/json")
def download_json_report():

    report_file = REPORT_DIR / "security_alerts.json"

    if not report_file.is_file():
        return jsonify({"error": "JSON report not found."}), 404

    return send_file(
        report_file,
        as_attachment=True,
        download_name="security_alerts.json",
        mimetype="application/json"
    )

@app.route("/api/reports/download/csv")
def download_csv_report():

    report_file = REPORT_DIR / "security_alerts.csv"

    if not report_file.is_file():
        return jsonify({"error": "CSV report not found."}), 404

    return send_file(
        report_file,
        as_attachment=True,
        download_name="security_alerts.csv",
        mimetype="text/csv"
    )
@app.route("/monitoring")
def network_monitoring_page():
    return render_template("monitoring.html")


@app.route("/api/monitoring-data")
def monitoring_data():
    try:
        summary = read_json_file(SUMMARY_FILE, {})
        timeline = read_json_file(TIMELINE_FILE, [])
        alerts = read_json_file(ALERT_FILE, [])

        if not isinstance(summary, dict):
            raise ValueError("Invalid scan summary.")

        if not isinstance(timeline, list):
            raise ValueError("Invalid traffic timeline.")

        if not isinstance(alerts, list):
            raise ValueError("Invalid security alerts.")

        total_syn_packets = sum(
            item.get("syn_packets", 0)
            for item in timeline
        )

        unique_ports = max(
            (alert.get("unique_ports", 0) for alert in alerts),
            default=0
        )

        return jsonify({
            "total_packets": summary.get("total_packets", 0),
            "total_syn_packets": total_syn_packets,
            "unique_destination_ports": unique_ports,
            "traffic_timeline": timeline
        })

    except (ValueError, TypeError) as error:
        return jsonify({"error": str(error)}), 500

@app.route("/threat-detection")
def threat_detection_page():
    return render_template("threat_detection.html")

@app.route("/settings")
def settings_page():
    return render_template("settings.html")


# ==========================================
# START FLASK APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
