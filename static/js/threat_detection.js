
document.addEventListener("DOMContentLoaded", function () {

    const runButton = document.getElementById("runThreatDetectionBtn");
    const statusMessage = document.getElementById("threatDetectionStatus");
    const resultsTable = document.getElementById("threatResultsTable");
    const severityElement = document.getElementById("threatSeverity");

    // Load latest detection results
    async function loadThreatResults() {

        try {

            const response = await fetch("/api/dashboard-data");

            if (!response.ok) {
                throw new Error("Unable to load detection results.");
            }

            const data = await response.json();
            const alerts = data.alerts || [];

            resultsTable.replaceChildren();

            if (alerts.length === 0) {

                const row = document.createElement("tr");
                const cell = document.createElement("td");

                cell.colSpan = 5;
                cell.textContent = "No threats detected.";

                row.appendChild(cell);
                resultsTable.appendChild(row);

                severityElement.textContent = "NONE";
                return;
            }

            // Latest alert
            const alert = alerts[alerts.length - 1];

            severityElement.textContent = alert.severity;

            const row = document.createElement("tr");

            const values = [
                alert.source_ip,
                alert.destination_ip,
                alert.syn_packets,
                alert.unique_ports
            ];

            values.forEach(value => {

                const cell = document.createElement("td");
                cell.textContent = value ?? "N/A";

                row.appendChild(cell);
            });

            const severityCell = document.createElement("td");
            const badge = document.createElement("span");

            badge.textContent = alert.severity;
            badge.className =
                "severity-badge " + alert.severity.toLowerCase();

            severityCell.appendChild(badge);
            row.appendChild(severityCell);

            resultsTable.appendChild(row);

        } catch (error) {

            console.error("Threat results error:", error);

            statusMessage.textContent = error.message;
            statusMessage.style.color = "#ef4444";
        }
    }

    // Run detection engine
    async function runDetection() {

        runButton.disabled = true;
        runButton.textContent = "⏳ Running Detection...";

        statusMessage.textContent =
            "Analyzing network traffic. Please wait...";

        statusMessage.style.color = "#38bdf8";

        try {

            const response = await fetch("/api/run-detection", {
                method: "POST"
            });

            const result = await response.json();

            if (!response.ok || !result.success) {
                throw new Error(
                    result.message || "Detection failed."
                );
            }

            statusMessage.textContent =
                "✓ " + result.message;

            statusMessage.style.color = "#22c55e";

            await loadThreatResults();

        } catch (error) {

            console.error("Detection error:", error);

            statusMessage.textContent =
                "✗ " + error.message;

            statusMessage.style.color = "#ef4444";

        } finally {

            runButton.disabled = false;
            runButton.textContent = "▶ Run Detection";
        }
    }

    runButton.addEventListener("click", runDetection);

    // Initial page loading
    loadThreatResults();

});
