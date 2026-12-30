
import os
import joblib
import pandas as pd

from flask import Flask, request, jsonify
from feature_extractor import extract_url_features

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Load the URL-only model
model = joblib.load(
    os.path.join(BASE_DIR, "url_only_rf_model.pkl")
)

features = joblib.load(
    os.path.join(BASE_DIR, "url_only_features.pkl")
)


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "message": "ScamShield URL-only API is running"
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "running"})


@app.route("/predict-url", methods=["POST"])
def predict_url():

    try:
        data = request.get_json(silent=True) or {}
        url = data.get("url", "")

        if not isinstance(url, str) or not url.strip():
            return jsonify({"error": "Please provide a valid URL"}), 400

        # Extract six features from the submitted URL
        extracted = extract_url_features(url)

        # Arrange features in the exact training order
        input_data = pd.DataFrame(
            [[extracted[name] for name in features]],
            columns=features
        )

        # Predict
        prediction = int(model.predict(input_data)[0])
        probabilities = model.predict_proba(input_data)[0]

        phishing_index = list(model.classes_).index(1)
        risk_score = round(
            float(probabilities[phishing_index]) * 100, 2
        )

        classification = (
            "Phishing" if prediction == 1 else "Legitimate"
        )

        return jsonify({
            "url": url,
            "classification": classification,
            "risk_score": risk_score,
            "extracted_features": extracted
        })

    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(debug=True, port=5001)
