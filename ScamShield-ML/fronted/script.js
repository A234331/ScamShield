(() => {
    "use strict";

    // Automatically use the current origin when served by ScamShieldAPI.
    // Fall back to http://localhost:8080 when opened directly via file:// or another dev server.
    const API_BASE =
        window.location.protocol === "http:" || window.location.protocol === "https:"
            ? (window.location.port === "8080" ? window.location.origin : "http://localhost:8080")
            : "http://localhost:8080";

    const HISTORY_KEY = "scamshield_scan_history_v1";
    const MAX_HISTORY = 10;

    const SAMPLE_PRESETS = {
        url: [
            {
                label: "Safe URL",
                fill: () => {
                    urlField.value = "https://www.wikipedia.org/";
                }
            },
            {
                label: "Suspicious HTTP",
                fill: () => {
                    urlField.value = "http://login-verify.example.com/update-account?session=123456";
                }
            },
            {
                label: "Phishing IP URL",
                fill: () => {
                    urlField.value = "http://192.168.1.45/paypal/verify-account/login?urgent=true&confirm=1";
                }
            }
        ],
        message: [
            {
                label: "Normal text",
                fill: () => {
                    messageField.value = "Hi, are we still meeting for coffee at 4 PM today?";
                    updateCounters();
                }
            },
            {
                label: "OTP scam",
                fill: () => {
                    messageField.value = "URGENT: Your bank account is suspended due to unauthorized activity. Share your OTP immediately to verify your account: http://192.168.0.10/verify-bank";
                    updateCounters();
                }
            },
            {
                label: "Prize lure",
                fill: () => {
                    messageField.value = "Congratulations! You won a cash reward in our lottery. Act now within 24 hours to claim your prize and update your KYC.";
                    updateCounters();
                }
            }
        ],
        email: [
            {
                label: "Normal email",
                fill: () => {
                    senderField.value = "team@university.edu";
                    subjectField.value = "Weekly project meeting notes";
                    emailBodyField.value = "Hello everyone, please find attached the summary from today's meeting. Let me know if you have any edits.";
                    updateCounters();
                }
            },
            {
                label: "PayPal phish",
                fill: () => {
                    senderField.value = "alert@paypa1-security.com";
                    subjectField.value = "Final warning: Account suspended";
                    emailBodyField.value = "Your account has been suspended. Immediately verify your password and credit card details at http://paypa1-verify.example.com/login within 24 hours.";
                    updateCounters();
                }
            },
            {
                label: "KYC alert",
                fill: () => {
                    senderField.value = "support@bank-verify-alert.com";
                    subjectField.value = "Action required: Update your KYC";
                    emailBodyField.value = "Dear customer, your debit card and net banking access will be permanently blocked unless you confirm your account and provide OTP today.";
                    updateCounters();
                }
            }
        ]
    };

    const TYPE_LABELS = {
        url: "Analyze URL",
        message: "Analyze Message",
        email: "Analyze Email"
    };

    // DOM References
    const tabs = Array.from(document.querySelectorAll(".tab"));
    const overviewCards = Array.from(document.querySelectorAll(".overview-card"));
    const navLinks = Array.from(document.querySelectorAll(".nav-link"));

    const panels = {
        url: document.getElementById("panel-url"),
        message: document.getElementById("panel-message"),
        email: document.getElementById("panel-email")
    };

    const form = document.getElementById("analyzer-form");
    const urlField = document.getElementById("url-field");
    const messageField = document.getElementById("message-field");
    const senderField = document.getElementById("sender-field");
    const subjectField = document.getElementById("subject-field");
    const emailBodyField = document.getElementById("email-body-field");

    const messageCounter = document.getElementById("message-counter");
    const emailCounter = document.getElementById("email-counter");
    const presetsList = document.getElementById("presets-list");

    const formError = document.getElementById("form-error");
    const formErrorText = document.getElementById("form-error-text");

    const analyzeBtn = document.getElementById("analyze-btn");
    const clearBtn = document.getElementById("clear-btn");

    const resultContent = document.getElementById("result-content");
    const resultsSubtitle = document.getElementById("results-subtitle");
    const copyResultBtn = document.getElementById("copy-result-btn");
    const copyResultText = document.getElementById("copy-result-text");

    const historyList = document.getElementById("history-list");
    const clearHistoryBtn = document.getElementById("clear-history-btn");

    const apiStatusPill = document.getElementById("api-status-pill");
    const apiStatusDot = document.getElementById("api-status-dot");
    const apiStatusText = document.getElementById("api-status-text");
    const sidebarStatusDot = document.getElementById("sidebar-status-dot");
    const sidebarStatusText = document.getElementById("sidebar-status-text");
    const apiBaseLabel = document.getElementById("api-base-label");
    const refreshHealthBtn = document.getElementById("refresh-health-btn");

    let selectedType = "url";
    let lastReport = null;
    let scanHistory = loadHistory();

    apiBaseLabel.textContent = API_BASE.replace(/^https?:\/\//, "");

    // ==========================================================
    // Initialization
    // ==========================================================
    renderPresets();
    renderHistory();
    updateCounters();
    checkHealth();

    // ==========================================================
    // Navigation & Tab Switching
    // ==========================================================
    navLinks.forEach((link) => {
        link.addEventListener("click", () => {
            navLinks.forEach((item) => {
                item.classList.remove("active");
                item.removeAttribute("aria-current");
            });
            link.classList.add("active");
            link.setAttribute("aria-current", "page");
        });
    });

    tabs.forEach((tab, index) => {
        tab.addEventListener("click", () => switchType(tab.dataset.type));

        tab.addEventListener("keydown", (event) => {
            let nextIndex = -1;
            if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
            if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
            if (event.key === "Home") nextIndex = 0;
            if (event.key === "End") nextIndex = tabs.length - 1;

            if (nextIndex !== -1) {
                event.preventDefault();
                const targetTab = tabs[nextIndex];
                switchType(targetTab.dataset.type);
                targetTab.focus();
            }
        });
    });

    overviewCards.forEach((card) => {
        card.addEventListener("click", () => {
            const type = card.dataset.selectType;
            switchType(type);
            document.getElementById("analysis").scrollIntoView({ behavior: "smooth", block: "start" });
        });
    });

    function switchType(type) {
        if (!panels[type]) return;
        selectedType = type;

        tabs.forEach((tab) => {
            const isActive = tab.dataset.type === type;
            tab.classList.toggle("active", isActive);
            tab.setAttribute("aria-selected", String(isActive));
            tab.tabIndex = isActive ? 0 : -1;
        });

        overviewCards.forEach((card) => {
            card.classList.toggle("active", card.dataset.selectType === type);
        });

        Object.entries(panels).forEach(([key, panel]) => {
            panel.classList.toggle("hidden", key !== type);
        });

        setAnalyzeButtonIdle(type);
        hideError();
        renderPresets();
    }

    function renderPresets() {
        const presets = SAMPLE_PRESETS[selectedType] || [];
        presetsList.innerHTML = "";
        presets.forEach((preset) => {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "preset-chip";
            btn.textContent = preset.label;
            btn.addEventListener("click", () => {
                hideError();
                preset.fill();
            });
            presetsList.appendChild(btn);
        });
    }

    // ==========================================================
    // Counters & Shortcuts
    // ==========================================================
    messageField.addEventListener("input", updateCounters);
    emailBodyField.addEventListener("input", updateCounters);

    [messageField, emailBodyField].forEach((textarea) => {
        textarea.addEventListener("keydown", (event) => {
            if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
                event.preventDefault();
                form.requestSubmit();
            }
        });
    });

    function updateCounters() {
        messageCounter.textContent = formatCounter(messageField.value);
        emailCounter.textContent = formatCounter(emailBodyField.value);
    }

    function formatCounter(text) {
        const chars = text.length;
        const urls = (text.match(/https?:\/\/[^\s]+/gi) || []).length;
        return `${chars} ${chars === 1 ? "char" : "chars"} · ${urls} ${urls === 1 ? "URL" : "URLs"}`;
    }

    // ==========================================================
    // API Health Check
    // ==========================================================
    refreshHealthBtn.addEventListener("click", () => checkHealth());

    async function checkHealth() {
        setHealthState("checking", "Checking API…");

        try {
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), 4000);
            const response = await fetch(`${API_BASE}/api/health`, { signal: controller.signal });
            clearTimeout(timer);

            if (!response.ok) {
                throw new Error("Health check failed");
            }

            const data = await response.json();
            const vtNote = data.virusTotalConfigured ? " · VT Ready" : "";
            setHealthState("online", `API Online${vtNote}`);
        } catch {
            setHealthState("offline", "API Offline");
        }
    }

    function setHealthState(state, label) {
        apiStatusPill.classList.remove("status-online", "status-offline", "status-checking");
        apiStatusDot.classList.remove("online", "offline");
        sidebarStatusDot.classList.remove("online", "offline");

        if (state === "online") {
            apiStatusPill.classList.add("status-online");
            apiStatusDot.classList.add("online");
            sidebarStatusDot.classList.add("online");
        } else if (state === "offline") {
            apiStatusPill.classList.add("status-offline");
            apiStatusDot.classList.add("offline");
            sidebarStatusDot.classList.add("offline");
        } else {
            apiStatusPill.classList.add("status-checking");
        }

        apiStatusText.textContent = label;
        sidebarStatusText.textContent = label;
    }

    // ==========================================================
    // Clear & Form Submission
    // ==========================================================
    clearBtn.addEventListener("click", () => {
        if (selectedType === "url") {
            urlField.value = "";
            urlField.focus();
        } else if (selectedType === "message") {
            messageField.value = "";
            messageField.focus();
        } else {
            senderField.value = "";
            subjectField.value = "";
            emailBodyField.value = "";
            senderField.focus();
        }
        updateCounters();
        hideError();
    });

    form.addEventListener("submit", async (event) => {
        event.preventDefault();
        hideError();

        const request = buildRequestPayload();
        if (!request) return;

        setAnalyzing(true);
        renderLoading(selectedType);

        try {
            const response = await fetch(`${API_BASE}${request.endpoint}`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(request.body)
            });

            const data = await response.json().catch(() => ({}));

            if (!response.ok) {
                throw new Error(data.error || `Request failed with status ${response.status}`);
            }

            const report = {
                id: Date.now().toString(36),
                type: data.type || selectedType,
                target: request.preview,
                timestamp: new Date().toISOString(),
                riskScore: Number(data.riskScore) || 0,
                classification: data.classification || "LOW RISK",
                indicators: Array.isArray(data.indicators) ? data.indicators : [],
                recommendation: data.recommendation || "",
                mlPrediction: data.mlPrediction || "Not Available",
                mlProbability: typeof data.mlProbability === "number" ? data.mlProbability : -1
            };

            lastReport = report;
            renderReport(report);
            pushHistory(report);
            setHealthState("online", apiStatusText.textContent.startsWith("API Online") ? apiStatusText.textContent : "API Online");

        } catch (error) {
            const isNetworkError = error instanceof TypeError;
            const message = isNetworkError
                ? `Unable to reach ScamShield API at ${API_BASE}. Make sure ScamShieldAPI is running.`
                : (error.message || "Analysis failed. Please try again.");

            if (isNetworkError) {
                setHealthState("offline", "API Offline");
            }
            showError(message);
            renderErrorState(message);
        } finally {
            setAnalyzing(false);
        }
    });

    function buildRequestPayload() {
        if (selectedType === "url") {
            const url = urlField.value.trim();
            if (!url) {
                showError("Please enter a URL to analyze.");
                urlField.focus();
                return null;
            }
            return {
                endpoint: "/api/analyze-url",
                body: { url },
                preview: url
            };
        }

        if (selectedType === "message") {
            const message = messageField.value.trim();
            if (!message) {
                showError("Please enter a message to analyze.");
                messageField.focus();
                return null;
            }
            return {
                endpoint: "/api/analyze-message",
                body: { message },
                preview: truncate(message, 88)
            };
        }

        const sender = senderField.value.trim();
        const subject = subjectField.value.trim();
        const body = emailBodyField.value.trim();

        if (!sender && !subject && !body) {
            showError("Please provide at least a sender email, subject, or body.");
            senderField.focus();
            return null;
        }

        const previewParts = [sender, subject || truncate(body, 60)].filter(Boolean);
        return {
            endpoint: "/api/analyze-email",
            body: { sender, subject, body },
            preview: previewParts.join(" — ")
        };
    }

    function setAnalyzing(busy) {
        analyzeBtn.disabled = busy;
        if (busy) {
            analyzeBtn.innerHTML = `<span class="spinner" aria-hidden="true"></span><span>Analyzing…</span>`;
        } else {
            setAnalyzeButtonIdle(selectedType);
        }
    }

    function setAnalyzeButtonIdle(type) {
        analyzeBtn.innerHTML = `
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            </svg>
            <span id="analyze-btn-text">${escapeHTML(TYPE_LABELS[type])}</span>
        `;
    }

    function showError(message) {
        formErrorText.textContent = message;
        formError.classList.remove("hidden");
    }

    function hideError() {
        formError.classList.add("hidden");
        formErrorText.textContent = "";
    }

    // ==========================================================
    // Render Result States
    // ==========================================================
    function renderLoading(type) {
        copyResultBtn.classList.add("hidden");
        resultsSubtitle.textContent = `Running ${type} threat checks…`;
        resultContent.innerHTML = `
            <div class="loading-state">
                <div class="loading-spinner" aria-hidden="true"></div>
                <h3>Analyzing ${escapeHTML(type.toUpperCase())}…</h3>
                <p>Evaluating rules, threat indicators, and available ML signals.</p>
            </div>
        `;
    }

    function renderErrorState(message) {
        copyResultBtn.classList.add("hidden");
        resultsSubtitle.textContent = "Analysis could not be completed.";
        resultContent.innerHTML = `
            <div class="error-state">
                <h3>Analysis Failed</h3>
                <p>${escapeHTML(message)}</p>
                <button type="button" class="btn btn-secondary" id="retry-btn">Try again</button>
            </div>
        `;
        const retryBtn = document.getElementById("retry-btn");
        if (retryBtn) {
            retryBtn.addEventListener("click", () => form.requestSubmit());
        }
    }

    function renderReport(report) {
        const clampedScore = Math.max(0, Math.min(100, Math.round(report.riskScore)));
        const severity = getSeverity(clampedScore);
        const radius = 46;
        const circumference = 2 * Math.PI * radius;
        const offset = circumference * (1 - clampedScore / 100);

        const indicatorsMarkup = report.indicators.length > 0
            ? report.indicators
                .map((item) => `
                    <li>
                        <span class="indicator-dot" style="background:${severity.color}" aria-hidden="true"></span>
                        <span>${escapeHTML(item)}</span>
                    </li>
                `)
                .join("")
            : `<li><span class="indicator-dot" style="background:#22c55e" aria-hidden="true"></span><span>No suspicious indicators flagged.</span></li>`;

        const mlMarkup = report.mlProbability >= 0
            ? `
                <div class="ml-row">
                    <span>Prediction: <strong>${escapeHTML(report.mlPrediction)}</strong></span>
                    <span>Phishing probability: <strong>${report.mlProbability.toFixed(2)}%</strong></span>
                </div>
                <div class="ml-bar-track" aria-hidden="true">
                    <div class="ml-bar-fill" style="width:${Math.max(0, Math.min(100, report.mlProbability))}%; background:${report.mlProbability >= 60 ? "#ef4444" : report.mlProbability >= 30 ? "#f59e0b" : "#22c55e"}"></div>
                </div>
            `
            : `<p class="ml-unavailable">${report.type === "url" ? "ML model service (port 5001) is not running — score reflects rule-based & threat intelligence checks." : "ML classification is currently available for URL scans; message and email scans use rule-based + embedded URL analysis."}</p>`;

        resultsSubtitle.textContent = `${report.type.toUpperCase()} scan completed.`;
        copyResultBtn.classList.remove("hidden");

        resultContent.innerHTML = `
            <div class="result-summary">
                <div class="gauge-wrap" role="img" aria-label="Risk score ${clampedScore} out of 100">
                    <svg class="gauge-svg" viewBox="0 0 112 112">
                        <circle class="gauge-track" cx="56" cy="56" r="${radius}"></circle>
                        <circle
                            class="gauge-fill"
                            cx="56"
                            cy="56"
                            r="${radius}"
                            stroke="${severity.color}"
                            stroke-dasharray="${circumference.toFixed(2)}"
                            stroke-dashoffset="${offset.toFixed(2)}"
                        ></circle>
                    </svg>
                    <div class="gauge-center" aria-hidden="true">
                        <span class="gauge-score">${clampedScore}</span>
                        <span class="gauge-max">/ 100</span>
                    </div>
                </div>

                <div class="result-meta">
                    <span class="severity-badge ${severity.className}">${escapeHTML(report.classification)}</span>
                    <p class="result-target">${escapeHTML(truncate(report.target, 110))}</p>
                    <p class="result-timestamp">${escapeHTML(formatTimestamp(report.timestamp))}</p>
                </div>
            </div>

            <div class="result-block">
                <div class="block-heading">
                    <h3>Recommendation</h3>
                </div>
                <p class="recommendation-text">${escapeHTML(report.recommendation)}</p>
            </div>

            <div class="result-block">
                <div class="block-heading">
                    <h3>Detected Indicators</h3>
                    <span class="count-badge">${report.indicators.length}</span>
                </div>
                <ul class="indicators-list">${indicatorsMarkup}</ul>
            </div>

            <div class="result-block">
                <div class="block-heading">
                    <h3>Machine Learning Analysis</h3>
                </div>
                ${mlMarkup}
            </div>
        `;
    }

    function getSeverity(score) {
        if (score >= 60) {
            return { className: "severity-high", color: "#ef4444" };
        }
        if (score >= 30) {
            return { className: "severity-medium", color: "#f59e0b" };
        }
        return { className: "severity-low", color: "#22c55e" };
    }

    // Copy Report
    copyResultBtn.addEventListener("click", async () => {
        if (!lastReport) return;

        const lines = [
            `ScamShield Threat Report`,
            `Type: ${lastReport.type.toUpperCase()}`,
            `Target: ${lastReport.target}`,
            `Risk Score: ${lastReport.riskScore}/100 (${lastReport.classification})`,
            `Recommendation: ${lastReport.recommendation}`,
            `Indicators:`,
            ...(lastReport.indicators.length
                ? lastReport.indicators.map((item) => `- ${item}`)
                : ["- None"]),
            `ML Prediction: ${lastReport.mlPrediction}${lastReport.mlProbability >= 0 ? ` (${lastReport.mlProbability.toFixed(2)}%)` : ""}`,
            `Scanned: ${formatTimestamp(lastReport.timestamp)}`
        ];

        try {
            await navigator.clipboard.writeText(lines.join("\n"));
            copyResultText.textContent = "Copied!";
            setTimeout(() => {
                copyResultText.textContent = "Copy report";
            }, 1800);
        } catch {
            copyResultText.textContent = "Copy failed";
            setTimeout(() => {
                copyResultText.textContent = "Copy report";
            }, 1800);
        }
    });

    // ==========================================================
    // Recent Scan History (localStorage)
    // ==========================================================
    clearHistoryBtn.addEventListener("click", () => {
        scanHistory = [];
        saveHistory();
        renderHistory();
    });

    function pushHistory(report) {
        scanHistory = [report, ...scanHistory].slice(0, MAX_HISTORY);
        saveHistory();
        renderHistory();
    }

    function renderHistory() {
        historyList.innerHTML = "";

        if (scanHistory.length === 0) {
            clearHistoryBtn.classList.add("hidden");
            const p = document.createElement("p");
            p.className = "history-empty";
            p.textContent = "No scans yet in this session.";
            historyList.appendChild(p);
            return;
        }

        clearHistoryBtn.classList.remove("hidden");

        scanHistory.forEach((entry) => {
            const severity = getSeverity(entry.riskScore);
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "history-item";
            btn.innerHTML = `
                <span class="history-type">${escapeHTML(entry.type)}</span>
                <span class="history-preview">${escapeHTML(entry.target)}</span>
                <span class="history-score">${entry.riskScore}/100</span>
                <span class="severity-badge ${severity.className}">${escapeHTML(entry.classification)}</span>
            `;
            btn.addEventListener("click", () => {
                lastReport = entry;
                renderReport(entry);
                document.getElementById("results-heading").scrollIntoView({ behavior: "smooth", block: "start" });
            });
            historyList.appendChild(btn);
        });
    }

    function loadHistory() {
        try {
            const raw = localStorage.getItem(HISTORY_KEY);
            const parsed = raw ? JSON.parse(raw) : [];
            return Array.isArray(parsed) ? parsed.slice(0, MAX_HISTORY) : [];
        } catch {
            return [];
        }
    }

    function saveHistory() {
        try {
            localStorage.setItem(HISTORY_KEY, JSON.stringify(scanHistory));
        } catch {
            // Ignore storage quota or privacy-mode errors.
        }
    }

    // ==========================================================
    // Helpers
    // ==========================================================
    function truncate(text, maxLen) {
        if (!text || text.length <= maxLen) return text || "";
        return text.slice(0, maxLen - 1) + "…";
    }

    function formatTimestamp(isoString) {
        try {
            return new Date(isoString).toLocaleString();
        } catch {
            return isoString;
        }
    }

    function escapeHTML(value) {
        return String(value ?? "").replace(/[&<>"']/g, (char) => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        })[char]);
    }
})();
