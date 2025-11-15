function scanURL() {
  const urlInput = document.getElementById("urlInput");
  const url = urlInput.value.trim();
  if (!url) {
    alert("Please enter a URL");
    return;
  }
  // Show loading...
  document.getElementById("loading").style.display = "block";
  document.getElementById("results").style.display = "none";
  document.getElementById("scanBtn").disabled = true;
  // Simulate scanning delay
  setTimeout(function () {
    const result = detectPhishing(url);
    displayResults(result);
    // Hide loading
    document.getElementById("loading").style.display = "none";
    document.getElementById("scanBtn").disabled = false;
  }, 1500);
}

function detectPhishing(url) {
  const redFlags = [];
  let suspicionScore = 0;
  try {
    const urlObj = new URL(url.startsWith("http") ? url : "http://" + url);
    const hostname = urlObj.hostname.toLowerCase();
    // Check 1: Too many dots
    const dotCount = hostname.split(".").length - 1;
    if (dotCount >= 3) {
      redFlags.push(`Excessive subdomains detected: ${dotCount} dots`);
      suspicionScore += 20;
    }
    // Check 2: '@' symbol
    if (url.includes("@")) {
      redFlags.push("Contains '@' symbol - common phishing tactic");
      suspicionScore += 25;
    }
    // Check 3: IP address instead of domain
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
      redFlags.push("Uses IP address instead of domain name");
      suspicionScore += 30;
    }
    // Check 4: Suspicious TLDs
    const suspiciousTLDs = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top"];
    if (suspiciousTLDs.some((tld) => hostname.endsWith(tld))) {
      redFlags.push("Suspicious top-level domain detected");
      suspicionScore += 15;
    }
    // Check 5: Common brand misspellings
    const misspellings = {
      g00gle: "google",
      go0gle: "google",
      faceb00k: "facebook",
      facebok: "facebook",
      paypa1: "paypal",
      paypai: "paypal",
      amaz0n: "amazon",
      arazon: "amazon",
      micr0soft: "microsoft",
      mlcrosoft: "microsoft",
      app1e: "apple",
      appl3: "apple",
      netf1ix: "netflix",
      netfiix: "netflix",
    };
    for (const [misspell, original] of Object.entries(misspellings)) {
      if (hostname.includes(misspell)) {
        redFlags.push(`Possible ${original} brand impersonation detected`);
        suspicionScore += 35;
      }
    }
    // Check 6: Excessive hyphens
    const hyphenCount = (hostname.match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      redFlags.push(`Excessive hyphens in domain: ${hyphenCount}`);
      suspicionScore += 10;
    }
    // Check 7: Very long URL
    if (url.length > 75) {
      redFlags.push("Unusually long URL detected");
      suspicionScore += 10;
    }
    // Check 8: Missing HTTPS
    if (!url.startsWith("https")) {
      redFlags.push("Not using secure HTTPS protocol");
      suspicionScore += 15;
    }
    // Check 9: Phishing keywords
    const phishingKeywords = [
      "verify",
      "account",
      "secure",
      "login",
      "update",
      "confirm",
      "suspended",
    ];
    const foundKeywords = phishingKeywords.filter((keyword) =>
      url.toLowerCase().includes(keyword)
    );
    if (foundKeywords.length >= 2) {
      redFlags.push(
        `Multiple phishing keywords detected: ${foundKeywords.join(", ")}`
      );
      suspicionScore += 20;
    }
  } catch (error) {
    redFlags.push("Invalid URL format");
    suspicionScore += 100;
  }
  // Calculate safety score (inverse of suspicion)
  const safetyScore = Math.max(0, 100 - suspicionScore);
  return { safetyScore, redFlags };
}

function displayResults(result) {
  const resultsDiv = document.getElementById("results");
  const scoreDiv = document.getElementById("score");
  const verdictDiv = document.getElementById("verdict");
  const redFlagsDiv = document.getElementById("redFlags");
  // Determine safety level
  let level, verdict;
  if (result.safetyScore >= 70) {
    level = "safe";
    verdict = "This URL appears relatively safe.";
  } else if (result.safetyScore >= 40) {
    level = "warning";
    verdict = "Exercise caution with this URL.";
  } else {
    level = "danger";
    verdict = "High risk - likely a phishing attempt.";
  }
  // Update display
  resultsDiv.className = `results ${level}`;
  scoreDiv.textContent = `Safety Score: ${result.safetyScore}/100`;
  verdictDiv.textContent = verdict;
  // Display red flags
  if (result.redFlags.length > 0) {
    redFlagsDiv.innerHTML =
      `<h3>Red Flags Detected</h3>` +
      result.redFlags
        .map((flag) => `<div class="flag-item">${flag}</div>`)
        .join("");
  } else {
    redFlagsDiv.innerHTML = `<p style="color: #10b981;">No major red flags detected.</p>`;
  }
  resultsDiv.style.display = "block";
}

// Allow Enter key to trigger scan
document.getElementById("urlInput").addEventListener("keypress", function (e) {
  if (e.key === "Enter") scanURL();
});
