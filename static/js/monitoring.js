
document.addEventListener("DOMContentLoaded", async function () {

    const packetElement = document.getElementById("monitorPackets");
    const synElement = document.getElementById("monitorSyn");
    const portsElement = document.getElementById("monitorPorts");
    const chartCanvas = document.getElementById("monitorTrafficChart");

    let monitoringChart = null;

    async function loadMonitoringData() {

        try {

            const response = await fetch("/api/monitoring-data");

            if (!response.ok) {
                throw new Error("Unable to load monitoring data.");
            }

            const data = await response.json();

            // Update statistics
            packetElement.textContent = data.total_packets;
            synElement.textContent = data.total_syn_packets;
            portsElement.textContent = data.unique_destination_ports;

            // Prepare chart data
            const labels = data.traffic_timeline.map(item => item.time);
            const values = data.traffic_timeline.map(item => item.syn_packets);

            if (monitoringChart) {
                monitoringChart.data.labels = labels;
                monitoringChart.data.datasets[0].data = values;
                monitoringChart.update();
                return;
            }

            // Create traffic chart
            monitoringChart = new Chart(chartCanvas, {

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
                            }
                        }
                    }
                }
            });

        } catch (error) {

            console.error("Monitoring error:", error);

            packetElement.textContent = "Error";
            synElement.textContent = "Error";
            portsElement.textContent = "Error";

        }
    }

    await loadMonitoringData();

});
