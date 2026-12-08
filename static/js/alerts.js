
document.addEventListener("DOMContentLoaded", function () {

    // ==========================================
    // DOM ELEMENTS
    // ==========================================

    const searchInput = document.getElementById("alertSearch");
    const severityFilter = document.getElementById("severityFilter");
    const alertsTable = document.getElementById("allAlertsTable");
    const pageStatus = document.getElementById("alertPageStatus");

    const modal = document.getElementById("alertDetailsModal");
    const modalContent = document.getElementById("alertDetailsContent");
    const closeModalButton = document.getElementById("closeAlertModal");

    let allAlerts = [];

    // ==========================================
    // SAFE TABLE CELL CREATION
    // ==========================================

    function createCell(value) {
        const cell = document.createElement("td");
        cell.textContent = value ?? "N/A";
        return cell;
    }

    // ==========================================
    // UPDATE SUMMARY CARDS
    // ==========================================

    function updateSummary(alerts) {

        document.getElementById("alertTotal").textContent =
            alerts.length;

        document.getElementById("alertHigh").textContent =
            alerts.filter(alert => alert.severity === "HIGH").length;

        document.getElementById("alertMedium").textContent =
            alerts.filter(alert => alert.severity === "MEDIUM").length;

        document.getElementById("alertLow").textContent =
            alerts.filter(alert => alert.severity === "LOW").length;
    }

    // ==========================================
    // ALERT INVESTIGATION MODAL
    // ==========================================

    function showAlertDetails(alert, index) {

        modalContent.replaceChildren();

        const details = [
            ["Alert ID", "#" + (index + 1)],
            ["Severity", alert.severity],
            ["Source IP", alert.source_ip],
            ["Destination IP", alert.destination_ip],
            ["First Seen", alert.first_seen],
            ["Last Seen", alert.last_seen],
            ["Scan Duration", alert.scan_duration + " seconds"],
            ["SYN Packets", alert.syn_packets],
            ["Unique Destination Ports", alert.unique_ports]
        ];

        // Create detail grid
        const grid = document.createElement("div");
        grid.className = "alert-detail-grid";

        details.forEach(([label, value]) => {

            const item = document.createElement("div");
            item.className = "alert-detail-item";

            const heading = document.createElement("p");
            heading.textContent = label;

            const detail = document.createElement("h3");
            detail.textContent = value ?? "Not available";

            item.append(heading, detail);
            grid.appendChild(item);
        });

        modalContent.appendChild(grid);

        // Detection classification
        const classification = document.createElement("div");
        classification.className = "alert-classification";

        const title = document.createElement("strong");
        title.textContent = "Detection Classification";

        const description = document.createElement("p");
        description.textContent =
            "Potential TCP port scan detected based on SYN packet activity and unique destination ports.";

        classification.append(title, description);
        modalContent.appendChild(classification);

        modal.hidden = false;
    }

    // ==========================================
    // DISPLAY ALERTS
    // ==========================================

    function displayAlerts(alerts) {

        alertsTable.replaceChildren();

        if (alerts.length === 0) {

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 6;
            cell.textContent = "No matching security alerts found.";
            cell.style.textAlign = "center";

            row.appendChild(cell);
            alertsTable.appendChild(row);

            return;
        }

        alerts.forEach(alert => {

            const row = document.createElement("tr");

            row.appendChild(createCell(alert.source_ip));
            row.appendChild(createCell(alert.destination_ip));
            row.appendChild(createCell(alert.unique_ports));
            row.appendChild(createCell(alert.scan_duration));

            // Severity badge
            const severityCell = document.createElement("td");
            const severityBadge = document.createElement("span");

            severityBadge.textContent = alert.severity;

            severityBadge.className =
                "severity-badge " +
                String(alert.severity || "unknown").toLowerCase();

            severityCell.appendChild(severityBadge);
            row.appendChild(severityCell);

            // View button
            const actionCell = document.createElement("td");
            const viewButton = document.createElement("button");

            viewButton.textContent = "View";
            viewButton.type = "button";
            viewButton.className = "view-alert-btn";

            viewButton.addEventListener("click", function () {

                const originalIndex = allAlerts.indexOf(alert);

                showAlertDetails(alert, originalIndex);

            });

            actionCell.appendChild(viewButton);
            row.appendChild(actionCell);

            alertsTable.appendChild(row);
        });
    }

    // ==========================================
    // SEARCH AND SEVERITY FILTER
    // ==========================================

    function filterAlerts() {

        const searchValue =
            searchInput.value.toLowerCase().trim();

        const selectedSeverity = severityFilter.value;

        const filteredAlerts = allAlerts.filter(alert => {

            const sourceIP =
                String(alert.source_ip || "").toLowerCase();

            const destinationIP =
                String(alert.destination_ip || "").toLowerCase();

            const matchesSearch =
                sourceIP.includes(searchValue) ||
                destinationIP.includes(searchValue);

            const matchesSeverity =
                selectedSeverity === "ALL" ||
                alert.severity === selectedSeverity;

            return matchesSearch && matchesSeverity;
        });

        displayAlerts(filteredAlerts);
    }

    // ==========================================
    // LOAD ALERTS FROM FLASK API
    // ==========================================

    async function loadAlerts() {

        try {

            pageStatus.textContent = "Loading security alerts...";

            const response = await fetch("/api/dashboard-data");

            if (!response.ok) {
                throw new Error("Unable to load security alerts.");
            }

            const data = await response.json();

            allAlerts = Array.isArray(data.alerts)
                ? data.alerts
                : [];

            updateSummary(allAlerts);
            filterAlerts();

            pageStatus.textContent =
                "Successfully loaded " +
                allAlerts.length +
                " security alert(s).";

        } catch (error) {

            console.error("Alert loading error:", error);

            pageStatus.textContent = error.message;

            alertsTable.replaceChildren();

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 6;
            cell.textContent = "Unable to load security alerts.";

            row.appendChild(cell);
            alertsTable.appendChild(row);
        }
    }

    // ==========================================
    // MODAL CLOSE FUNCTIONALITY
    // ==========================================

    closeModalButton.addEventListener("click", function () {
        modal.hidden = true;
    });

    modal.addEventListener("click", function (event) {

        if (event.target === modal) {
            modal.hidden = true;
        }
    });

    document.addEventListener("keydown", function (event) {

        if (event.key === "Escape") {
            modal.hidden = true;
        }
    });

    // ==========================================
    // EVENT LISTENERS
    // ==========================================

    searchInput.addEventListener("input", filterAlerts);

    severityFilter.addEventListener("change", filterAlerts);

    // ==========================================
    // INITIALIZE
    // ==========================================

    loadAlerts();

});
