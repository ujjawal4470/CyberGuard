/**
 * CyberGuard Phishing URL Detector Controller
 */

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("phishingForm");
  const urlInput = document.getElementById("urlInput");
  const analyzeBtn = document.getElementById("analyzeBtn");
  const errorBox = document.getElementById("phishingError");
  const resultSection = document.getElementById("resultSection");

  async function runScan(url) {
    errorBox.classList.add("hidden");
    analyzeBtn.disabled = true;

    try {
      const data = await window.CyberGuard.apiFetch("/api/scan-url", {
        method: "POST",
        body: JSON.stringify({ url }),
      });

      document.getElementById("resultUrl").textContent = data.url;
      document.getElementById("resultDomain").textContent = data.domain;
      document.getElementById("resultScore").textContent = `${data.risk_score} / 100`;
      document.getElementById("resultDisclaimer").textContent = data.disclaimer;

      const badge = document.getElementById("resultBadge");
      badge.className = `badge ${window.CyberGuard.badgeClass(data.risk_level)}`;
      badge.textContent = `${data.risk_level} Risk`;

      const meter = document.getElementById("resultMeter");
      meter.style.width = `${Math.max(4, data.risk_score)}%`;
      meter.style.backgroundColor = window.CyberGuard.riskColor(data.risk_score);

      const findingsList = document.getElementById("findingsList");
      findingsList.innerHTML = "";

      data.findings.forEach((item) => {
        const card = document.createElement("div");
        card.className = "finding-item";

        const left = document.createElement("div");
        const title = document.createElement("h4");
        title.textContent = item.check;
        const detail = document.createElement("p");
        detail.textContent = item.detail;
        left.append(title, detail);

        const right = document.createElement("span");
        const sev = item.severity === "safe" ? "low" : item.severity;
        right.className = `badge badge-${sev}`;
        right.textContent = item.points > 0 ? `+${item.points} pts` : "0 pts";

        card.append(left, right);
        findingsList.appendChild(card);
      });

      resultSection.classList.remove("hidden");
    } catch (err) {
      resultSection.classList.add("hidden");
      errorBox.textContent = err.message;
      errorBox.classList.remove("hidden");
    } finally {
      analyzeBtn.disabled = false;
    }
  }

  if (form) {
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const url = urlInput.value.trim();
      if (url) runScan(url);
    });
  }

  document.querySelectorAll(".sample-url-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sample = btn.getAttribute("data-url");
      urlInput.value = sample;
      runScan(sample);
    });
  });
});

