
const tabs = document.querySelectorAll(".tab");

const inputAreas = {
    url: document.getElementById("url-input"),
    message: document.getElementById("message-input"),
    email: document.getElementById("email-input")
};

let selectedType = "url";

// Tab switching
tabs.forEach((tab) => {
    tab.addEventListener("click", () => {

        selectedType = tab.dataset.type;

        tabs.forEach((item) => item.classList.remove("active"));
        tab.classList.add("active");

        Object.values(inputAreas).forEach((area) => {
            area.classList.add("hidden");
        });

        inputAreas[selectedType].classList.remove("hidden");
    });
});

// Analyze button
const analyzeButton = document.getElementById("analyze-btn");

analyzeButton.addEventListener("click", async () => {

    if (selectedType !== "url") {
        alert("Message and Email analysis will be connected next.");
        return;
    }

    const url = document.getElementById("url").value.trim();

    if (!url) {
        alert("Please enter a URL.");
        return;
    }

    analyzeButton.disabled = true;
    analyzeButton.textContent = "Analyzing...";

    try {

        const response = await fetch(
            "http://localhost:8080/api/analyze-url",
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ url: url })
            }
        );

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.error || "Analysis failed");
        }

        console.log("Analysis Result:", result);

        displayResult(result);

    } catch (error) {

        console.error(error);

        alert("Unable to analyze URL. Check whether the Java API is running.");

    } finally {

        analyzeButton.disabled = false;
        analyzeButton.textContent = "Analyze Threat";
    }
});

// Display analysis result
function displayResult(result) {

    const resultCard = document.querySelector(".result-card");

    resultCard.innerHTML = `
        <h2>Analysis Results</h2>

        <h3>Risk Score: ${result.riskScore}/100</h3>

        <h3>Classification: ${result.classification}</h3>

        <h3>Detected Indicators:</h3>

        <ul>
            ${result.indicators.map(item =>
                `<li>${escapeHTML(item)}</li>`
            ).join("")}
        </ul>

        <h3>Recommendation:</h3>

        <p>${escapeHTML(result.recommendation)}</p>

        <h3>Machine Learning Prediction:</h3>

        <p>${escapeHTML(result.mlPrediction)}</p>

        <p>ML Probability: ${
            result.mlProbability >= 0
                ? result.mlProbability.toFixed(2) + "%"
                : "Not Available"
        }</p>
    `;
}

function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}
