/**
 * CyberGuard Scan History Controller
 * Fetches, filters, and deletes URL scan records from SQLite via Flask APIs.
 */

document.addEventListener("DOMContentLoaded", () => {
  const searchInput = document.getElementById("historySearch");
  const riskFilter = document.getElementById("riskFilter");
  const refreshBtn = document.getElementById("refreshHistoryBtn");
  const clearAllBtn = document.getElementById("clearAllBtn");
  const tbody = document.getElementById("historyTableBody");
  const feedback = document.getElementById("historyFeedback");

  function showFeedback(message, isError = false) {
    feedback.textContent = message;
    feedback.className = `alert ${isError ? "alert-error" : "alert-info"}`;
    feedback.classList.remove("hidden");
    setTimeout(() => feedback.classList.add("hidden"), 4000);
  }

  async function loadHistory() {
    const params = new URLSearchParams();
    const search = searchInput.value.trim();
    const risk = riskFilter.value;
    if (search) params.set("search", search);
    if (risk) params.set("risk_level", risk);

    const query = params.toString() ? `?${params.toString()}` : "";
    try {
      const data = await window.CyberGuard.apiFetch(`/api/history${query}`);
      renderTable(data.scans || []);
    } catch (err) {
      showFeedback(err.message, true);
    }
  }

  function renderTable(scans) {
    tbody.innerHTML = "";
    if (!scans.length) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "empty-state";
      td.textContent = "No matching scan records found.";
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
      tdScore.textContent = `${scan.risk_score}/100`;

      const tdLevel = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `badge ${window.CyberGuard.badgeClass(scan.risk_level)}`;
      badge.textContent = scan.risk_level;
      tdLevel.appendChild(badge);

      const tdFindings = document.createElement("td");
      const flagged = (scan.findings || []).filter((f) => f.points > 0).map((f) => f.check);
      tdFindings.textContent = flagged.length ? flagged.join(", ") : "Clean URL Structure";

      const tdTime = document.createElement("td");
      tdTime.className = "mono";
      tdTime.textContent = scan.scanned_at;

      const tdAction = document.createElement("td");
      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-danger btn-sm";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", async () => {
        try {
          await window.CyberGuard.apiFetch(`/api/history/${scan.id}`, { method: "DELETE" });
          showFeedback("Scan record deleted.");
          await loadHistory();
        } catch (err) {
          showFeedback(err.message, true);
        }
      });
      tdAction.appendChild(delBtn);

      tr.append(tdUrl, tdDomain, tdScore, tdLevel, tdFindings, tdTime, tdAction);
      tbody.appendChild(tr);
    });
  }

  let debounceTimer = null;
  searchInput.addEventListener("input", () => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(loadHistory, 250);
  });

  riskFilter.addEventListener("change", loadHistory);
  refreshBtn.addEventListener("click", loadHistory);

  clearAllBtn.addEventListener("click", async () => {
    if (!window.confirm("Are you sure you want to delete all scan history records?")) {
      return;
    }
    try {
      const res = await window.CyberGuard.apiFetch("/api/history", { method: "DELETE" });
      showFeedback(res.message);
      await loadHistory();
    } catch (err) {
      showFeedback(err.message, true);
    }
  });

  loadHistory();
});

