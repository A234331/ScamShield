
from flask import Flask, request, jsonify
import joblib
import pandas as pd
import os

app = Flask(__name__)

# Load saved model files
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

model = joblib.load(
    os.path.join(BASE_DIR, "random_forest_model.pkl")
)

selected_features = joblib.load(
    os.path.join(BASE_DIR, "selected_features.pkl")
)
print("\nSelected feature names:")
for feature in selected_features:
    print(feature)

print("Random Forest model loaded successfully!")
print("Selected features:", len(selected_features))
print("\nSelected feature names:")
for feature in selected_features:
    print(feature)


# Home route
@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "message": "ScamShield ML API is running!"
    })


# Health check
@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "model": "Random Forest"
    })


# Prediction API
@app.route("/predict", methods=["POST"])
def predict():

    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "error": "Please send valid JSON data."
            }), 400

        missing_features = [
            feature for feature in selected_features
            if feature not in data
        ]

        if missing_features:
            return jsonify({
                "error": "Missing required features",
                "missing_features": missing_features
            }), 400

        # Arrange input features in the exact training order
        input_data = pd.DataFrame(
            [[float(data[feature]) for feature in selected_features]],
            columns=selected_features
        )

        # Predict URL classification
        prediction = int(model.predict(input_data)[0])

        # Get probability of phishing
        phishing_index = list(model.classes_).index(1)
        risk_score = float(
            model.predict_proba(input_data)[0][phishing_index]
        ) * 100

        result = (
            "Phishing" if prediction == 1 else "Legitimate"
        )

        return jsonify({
            "prediction": prediction,
            "classification": result,
            "risk_score": round(risk_score, 2)
        })

    except (TypeError, ValueError):
        return jsonify({
            "error": "Feature values must be numeric."
        }), 400

    except Exception:
        return jsonify({
            "error": "Prediction failed."
        }), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
