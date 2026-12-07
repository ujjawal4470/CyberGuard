/**
 * CyberGuard Dashboard Controller
 * Loads real SQLite stats, renders Chart.js visualizations, and handles quick URL scans.
 */

document.addEventListener("DOMContentLoaded", () => {
  let distributionChart = null;
  let trendChart = null;

  const quickScanForm = document.getElementById("quickScanForm");
  const quickUrlInput = document.getElementById("quickUrlInput");
  const quickScanBtn = document.getElementById("quickScanBtn");
  const quickScanError = document.getElementById("quickScanError");
  const quickScanResult = document.getElementById("quickScanResult");

  function updateKPIs(stats) {
    document.getElementById("statTotal").textContent = stats.total_scans;
    document.getElementById("statSuspicious").textContent = stats.suspicious_count;
    document.getElementById("statSafe").textContent = stats.safe_looking_count;
    document.getElementById("statHigh").textContent = stats.high_count;
  }

  function renderRecentTable(scans) {
    const tbody = document.getElementById("recentScansBody");
    if (!tbody) return;
    tbody.innerHTML = "";

    if (!scans || scans.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-state";
      td.textContent = "No URLs scanned yet. Use the Quick URL Threat Scan above to run your first analysis.";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    scans.forEach((scan) => {
      const tr = document.createElement("tr");

      const tdUrl = document.createElement("td");
      tdUrl.className = "url-cell mono";
      tdUrl.title = scan.url;
      tdUrl.textContent = scan.url;

      const tdDomain = document.createElement("td");
      tdDomain.className = "mono";
      tdDomain.textContent = scan.domain;

      const tdScore = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = `${scan.risk_score}/100`;
      tdScore.appendChild(strong);

      const tdLevel = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `badge ${window.CyberGuard.badgeClass(scan.risk_level)}`;
      badge.textContent = scan.risk_level;
      tdLevel.appendChild(badge);

      const tdTime = document.createElement("td");
      tdTime.className = "mono";
      tdTime.textContent = scan.scanned_at;

      tr.append(tdUrl, tdDomain, tdScore, tdLevel, tdTime);
      tbody.appendChild(tr);
    });
  }

  function renderCharts(stats) {
    if (typeof Chart === "undefined") return;

    const distCanvas = document.getElementById("riskDistributionChart");
    const trendCanvas = document.getElementById("scanTrendChart");

    if (distCanvas) {
      const hasData = stats.total_scans > 0;
      const distData = hasData
        ? [stats.low_count, stats.medium_count, stats.high_count]
        : [1, 0, 0];

      if (distributionChart) distributionChart.destroy();
      distributionChart = new Chart(distCanvas, {
        type: "doughnut",
        data: {
          labels: hasData ? ["Low Risk", "Medium Risk", "High Risk"] : ["No Scans Yet"],
          datasets: [
            {
              data: distData,
              backgroundColor: hasData
                ? ["#10b981", "#f59e0b", "#ef4444"]
                : ["#1e293b"],
              borderColor: "#101b33",
              borderWidth: 3,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: "bottom",
              labels: { color: "#cbd5e1", padding: 16 },
            },
          },
          cutout: "66%",
        },
      });
    }

    if (trendCanvas) {
      const labels = stats.trend.length ? stats.trend.map((d) => d.date) : ["No Activity"];
      const totals = stats.trend.length ? stats.trend.map((d) => d.total) : [0];
      const suspicious = stats.trend.length ? stats.trend.map((d) => d.suspicious) : [0];

      if (trendChart) trendChart.destroy();
      trendChart = new Chart(trendCanvas, {
        type: "bar",
        data: {
          labels,
          datasets: [
            {
              label: "Total Scans",
              data: totals,
              backgroundColor: "rgba(6, 182, 212, 0.7)",
              borderRadius: 6,
            },
            {
              label: "Suspicious",
              data: suspicious,
              backgroundColor: "rgba(239, 68, 68, 0.75)",
              borderRadius: 6,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            x: {
              ticks: { color: "#94a3b8" },
              grid: { color: "rgba(148, 163, 184, 0.08)" },
            },
            y: {
              beginAtZero: true,
              ticks: { color: "#94a3b8", precision: 0 },
              grid: { color: "rgba(148, 163, 184, 0.08)" },
            },
          },
          plugins: {
            legend: {
              position: "bottom",
              labels: { color: "#cbd5e1", padding: 16 },
            },
          },
        },
      });
    }
  }

  async function refreshDashboard() {
    try {
      const stats = await window.CyberGuard.apiFetch("/api/stats");
      updateKPIs(stats);
      renderRecentTable(stats.recent_scans);
      renderCharts(stats);
    } catch (err) {
      console.error("Failed to load dashboard stats:", err);
    }
  }

  if (quickScanForm) {
    quickScanForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      quickScanError.classList.add("hidden");
      quickScanResult.classList.add("hidden");

      const url = quickUrlInput.value.trim();
      if (!url) return;

      quickScanBtn.disabled = true;
      try {
        const result = await window.CyberGuard.apiFetch("/api/scan-url", {
          method: "POST",
          body: JSON.stringify({ url }),
        });

        document.getElementById("quickResultUrl").textContent = result.url;
        document.getElementById("quickResultSummary").textContent =
          `Host: ${result.domain} • Risk Score: ${result.risk_score}/100 (${result.findings.length} check(s) evaluated)`;

        const badge = document.getElementById("quickResultBadge");
        badge.className = `badge ${window.CyberGuard.badgeClass(result.risk_level)}`;
        badge.textContent = `${result.risk_level} Risk`;

        quickScanResult.classList.remove("hidden");
        await refreshDashboard();
      } catch (err) {
        quickScanError.textContent = err.message;
        quickScanError.classList.remove("hidden");
      } finally {
        quickScanBtn.disabled = false;
      }
    });
  }

  refreshDashboard();
});

