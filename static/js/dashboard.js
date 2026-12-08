
// Chart instance
let severityChart = null;


// Create or update severity chart
function updateSeverityChart(data) {

    const canvas = document.getElementById("severityChart");

    if (!canvas || typeof Chart === "undefined") {
        console.error("Chart.js or chart canvas not available.");
        return;
    }

    const chartData = [
        data.high_alerts,
        data.medium_alerts,
        data.low_alerts
    ];

    if (severityChart) {

        severityChart.data.datasets[0].data = chartData;
        severityChart.update();

        return;
    }

    severityChart = new Chart(canvas, {

        type: "doughnut",

        data: {

            labels: ["High", "Medium", "Low"],

            datasets: [{

                data: chartData,

                backgroundColor: [
                    "#ef4444",
                    "#f59e0b",
                    "#22c55e"
                ],

                borderColor: "#172438",
                borderWidth: 4,
                hoverOffset: 8

            }]

        },

        options: {

            responsive: true,
            maintainAspectRatio: false,

            plugins: {

                legend: {
                    position: "bottom",
                    labels: {
                        color: "#cbd5e1",
                        padding: 20
                    }
                },

                tooltip: {
                    enabled: true
                }

            }

        }

    });

}

let trafficChart = null;

async function updateTrafficChart() {
    const canvas = document.getElementById("trafficChart");

    if (!canvas || typeof Chart === "undefined") {
        console.error("Traffic chart canvas or Chart.js unavailable.");
        return;
    }

    try {
        const response = await fetch("/api/traffic-timeline");

        if (!response.ok) {
            throw new Error("Unable to fetch traffic timeline.");
        }

        const timeline = await response.json();

        const labels = timeline.map(item => item.time);
        const values = timeline.map(item => item.syn_packets);

        if (trafficChart) {
            trafficChart.data.labels = labels;
            trafficChart.data.datasets[0].data = values;
            trafficChart.update();
            return;
        }

        trafficChart = new Chart(canvas, {
            type: "line",
            data: {
                labels: labels,
                datasets: [{
                    label: "TCP SYN Packets",
                    data: values,
                    borderColor: "#38bdf8",
                    backgroundColor: "rgba(56, 189, 248, 0.15)",
                    borderWidth: 3,
                    fill: true,
                    tension: 0.3,
                    pointRadius: 5,
                    pointBackgroundColor: "#38bdf8"
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        labels: {
                            color: "#cbd5e1"
                        }
                    }
                },
                scales: {
                    x: {
                        title: {
                            display: true,
                            text: "Time",
                            color: "#cbd5e1"
                        },
                        ticks: {
                            color: "#94a3b8"
                        },
                        grid: {
                            color: "rgba(148, 163, 184, 0.1)"
                        }
                    },
                    y: {
                        beginAtZero: true,
                        title: {
                            display: true,
                            text: "SYN Packets",
                            color: "#cbd5e1"
                        },
                        ticks: {
                            color: "#94a3b8",
                            precision: 0
                        },
                        grid: {
                            color: "rgba(148, 163, 184, 0.1)"
                        }
                    }
                }
            }
        });

    } catch (error) {
        console.error("Traffic chart error:", error);
    }
}


// Fetch security dashboard data from Flask API

async function loadDashboardData() {

    try {

        const response = await fetch("/api/dashboard-data");

        if (!response.ok) {
            throw new Error("Unable to fetch dashboard data");
        }

        const data = await response.json();

        if (data.error) {
            throw new Error(data.error);
        }
        await updateTrafficChart();

        // Update dashboard statistics
        document.getElementById("totalAlerts").textContent =
            data.total_alerts;

        document.getElementById("highAlerts").textContent =
            data.high_alerts;

        document.getElementById("mediumAlerts").textContent =
            data.medium_alerts;

        document.getElementById("lowAlerts").textContent =
            data.low_alerts;
        document.getElementById("totalPackets").textContent =
            data.total_packets;

        // Update recent alerts table
        updateAlertsTable(data.alerts);
        updateSeverityChart(data);

    } catch (error) {

        console.error("Dashboard error:", error);

        const table = document.getElementById("alertsTable");

        table.replaceChildren();

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 5;
        cell.textContent = "Unable to load security alerts.";

        row.appendChild(cell);
        table.appendChild(row);
    }
}


// Display security alerts in the table

function updateAlertsTable(alerts) {

    const table = document.getElementById("alertsTable");

    // Clear previous table contents
    table.replaceChildren();

    if (!alerts || alerts.length === 0) {

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 5;
        cell.textContent = "No security alerts found.";

        row.appendChild(cell);
        table.appendChild(row);

        return;
    }

    alerts.forEach(alert => {

        const row = document.createElement("tr");

        const values = [
            alert.source_ip,
            alert.destination_ip,
            alert.unique_ports,
            `${alert.scan_duration} seconds`
        ];

        values.forEach(value => {

            const cell = document.createElement("td");

            cell.textContent = value ?? "N/A";

            row.appendChild(cell);
        });

        // Severity column
        const severityCell = document.createElement("td");
        const severityBadge = document.createElement("span");

        severityBadge.textContent = alert.severity || "UNKNOWN";
        severityBadge.className =
            "severity-badge " +
            String(alert.severity || "unknown").toLowerCase();

        severityCell.appendChild(severityBadge);
        row.appendChild(severityCell);

        table.appendChild(row);

    });

}


// RUN DETECTION BUTTON
document.addEventListener("DOMContentLoaded", function () {

    const runButton = document.getElementById("runDetectionBtn");
    const statusMessage = document.getElementById("detectionStatus");

    if (!runButton) {
        console.error("Run Detection button not found.");
        return;
    }

    runButton.addEventListener("click", async function () {

        runButton.disabled = true;
        runButton.textContent = "⏳ Running Detection...";
        statusMessage.textContent = "Analyzing network traffic. Please wait...";
        statusMessage.style.color = "#38bdf8";

        try {
            const response = await fetch("/api/run-detection", {
                method: "POST"
            });

            const result = await response.json();

            if (!response.ok || !result.success) {
                throw new Error(result.message || "Detection failed.");
            }

            statusMessage.textContent =
                "✓ " + result.message;

            statusMessage.style.color = "#22c55e";

            // Refresh dashboard statistics and charts
            await loadDashboardData();

        } catch (error) {

            console.error("Detection error:", error);

            statusMessage.textContent =
                "✗ " + error.message;

            statusMessage.style.color = "#ef4444";

        } finally {

            runButton.disabled = false;
            runButton.textContent = "▶ Run Detection";

        }

    });

});



// Load dashboard when page opens
document.addEventListener("DOMContentLoaded", loadDashboardData);


// Refresh alert information every 10 seconds
setInterval(loadDashboardData, 10000);
