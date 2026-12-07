/**
 * CyberGuard Client-Side Password Strength Checker
 * Runs 100% in the browser. Passwords are NEVER sent to the server or logged.
 */

document.addEventListener("DOMContentLoaded", () => {
  const passwordInput = document.getElementById("passwordInput");
  const toggleBtn = document.getElementById("togglePasswordBtn");
  const clearBtn = document.getElementById("clearPasswordBtn");

  const strengthBadge = document.getElementById("strengthBadge");
  const strengthPlaceholder = document.getElementById("strengthPlaceholder");
  const strengthScoreEl = document.getElementById("strengthScore");
  const entropyBitsEl = document.getElementById("entropyBits");
  const strengthMeter = document.getElementById("strengthMeter");

  const patternWarningsEl = document.getElementById("patternWarnings");
  const improvementTipsEl = document.getElementById("improvementTips");

  const COMMON_WEAK_WORDS = [
    "password", "123456", "12345678", "qwerty", "admin", "letmein",
    "welcome", "iloveyou", "monkey", "dragon", "football", "abc123",
    "passw0rd", "cyberguard", "root", "user",
  ];

  const SEQUENTIAL_PATTERNS = [
    "0123", "1234", "2345", "3456", "4567", "5678", "6789",
    "abcd", "bcde", "cdef", "defg", "efgh", "qwer", "asdf", "zxcv",
  ];

  function setCriteriaState(id, met) {
    const el = document.getElementById(id);
    if (!el) return;
    el.classList.toggle("met", met);
  }

  function renderList(container, items, fallbackText) {
    container.innerHTML = "";
    const list = items.length ? items : [fallbackText];
    list.forEach((text) => {
      const li = document.createElement("li");
      li.textContent = text;
      container.appendChild(li);
    });
  }

  function evaluatePassword(pw) {
    if (!pw) {
      strengthBadge.classList.add("hidden");
      strengthPlaceholder.classList.remove("hidden");
      strengthScoreEl.textContent = "0";
      entropyBitsEl.textContent = "0";
      strengthMeter.style.width = "0%";
      ["critLength", "critUpper", "critLower", "critNumber", "critSymbol"].forEach((id) =>
        setCriteriaState(id, false)
      );
      renderList(
        patternWarningsEl,
        [],
        "Enter a password above to check for dictionary words, keyboard sequences, or repeated characters."
      );
      renderList(
        improvementTipsEl,
        [],
        "Use a passphrase of 4+ random words or at least 12–16 mixed characters."
      );
      return;
    }

    const hasLength12 = pw.length >= 12;
    const hasUpper = /[A-Z]/.test(pw);
    const hasLower = /[a-z]/.test(pw);
    const hasNumber = /[0-9]/.test(pw);
    const hasSymbol = /[^A-Za-z0-9]/.test(pw);

    setCriteriaState("critLength", hasLength12);
    setCriteriaState("critUpper", hasUpper);
    setCriteriaState("critLower", hasLower);
    setCriteriaState("critNumber", hasNumber);
    setCriteriaState("critSymbol", hasSymbol);

    let poolSize = 0;
    if (hasLower) poolSize += 26;
    if (hasUpper) poolSize += 26;
    if (hasNumber) poolSize += 10;
    if (hasSymbol) poolSize += 32;

    const entropy = poolSize > 0 ? Math.round(pw.length * Math.log2(poolSize)) : 0;

    let score = 0;
    score += Math.min(40, pw.length * 3);
    if (hasUpper) score += 12;
    if (hasLower) score += 12;
    if (hasNumber) score += 12;
    if (hasSymbol) score += 14;
    if (pw.length >= 16) score += 10;

    const lowerPw = pw.toLowerCase();
    const warnings = [];
    const tips = [];

    if (COMMON_WEAK_WORDS.some((word) => lowerPw.includes(word))) {
      score -= 30;
      warnings.push("Contains a commonly breached dictionary word or default password.");
    }

    if (SEQUENTIAL_PATTERNS.some((seq) => lowerPw.includes(seq))) {
      score -= 18;
      warnings.push("Contains predictable sequential characters or keyboard walks (e.g., 1234, qwerty).");
    }

    if (/(.)\1{2,}/.test(pw)) {
      score -= 15;
      warnings.push("Contains 3 or more repeated characters in a row (e.g., aaa, 111).");
    }

    if (pw.length < 8) {
      score = Math.min(score, 25);
      warnings.push("Password is shorter than 8 characters and can be brute-forced quickly.");
    }

    score = Math.max(0, Math.min(100, score));

    let level = "Weak";
    let badgeClass = "badge-high";
    let barColor = "#ef4444";

    if (score >= 75) {
      level = "Strong";
      badgeClass = "badge-low";
      barColor = "#10b981";
    } else if (score >= 45) {
      level = "Medium";
      badgeClass = "badge-medium";
      barColor = "#f59e0b";
    }

    if (!hasLength12) tips.push("Increase length to at least 12–16 characters.");
    if (!hasUpper) tips.push("Add uppercase letters (A–Z).");
    if (!hasLower) tips.push("Add lowercase letters (a–z).");
    if (!hasNumber) tips.push("Include numeric digits (0–9).");
    if (!hasSymbol) tips.push("Include special symbols such as ! @ # $ % & *.");
    if (warnings.length > 0) tips.push("Remove predictable words, sequences, or repeated characters.");

    strengthPlaceholder.classList.add("hidden");
    strengthBadge.classList.remove("hidden");
    strengthBadge.className = `badge ${badgeClass}`;
    strengthBadge.textContent = level;

    strengthScoreEl.textContent = String(score);
    entropyBitsEl.textContent = String(entropy);
    strengthMeter.style.width = `${Math.max(5, score)}%`;
    strengthMeter.style.backgroundColor = barColor;

    renderList(patternWarningsEl, warnings, "No common weak patterns detected.");
    renderList(
      improvementTipsEl,
      tips,
      "Great job! Store this password in a reputable password manager and enable MFA."
    );
  }

  if (passwordInput) {
    passwordInput.addEventListener("input", () => evaluatePassword(passwordInput.value));
  }

  if (toggleBtn && passwordInput) {
    toggleBtn.addEventListener("click", () => {
      const isHidden = passwordInput.type === "password";
      passwordInput.type = isHidden ? "text" : "password";
      toggleBtn.querySelector("span").textContent = isHidden ? "Hide" : "Show";
    });
  }

  if (clearBtn && passwordInput) {
    clearBtn.addEventListener("click", () => {
      passwordInput.value = "";
      evaluatePassword("");
      passwordInput.focus();
    });
  }
});

