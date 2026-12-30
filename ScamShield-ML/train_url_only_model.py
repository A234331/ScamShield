
import os
import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

# -----------------------------------
# 1. Load dataset
# -----------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATASET_PATH = os.path.join(
    BASE_DIR, "Phishing_Legitimate_full.csv"
)

df = pd.read_csv(DATASET_PATH)

print("Dataset loaded successfully")
print("Dataset shape:", df.shape)

# -----------------------------------
# 2. Define features
# -----------------------------------

url_features = [
    "PathLevel",
    "UrlLength",
    "NumDash",
    "NumQueryComponents",
    "NumNumericChars",
    "PathLength"
]

all_features = [
    "PathLevel",
    "UrlLength",
    "NumDash",
    "NumQueryComponents",
    "NumNumericChars",
    "PathLength",
    "PctExtHyperlinks",
    "PctExtResourceUrls",
    "InsecureForms",
    "PctNullSelfRedirectHyperlinks",
    "FrequentDomainNameMismatch",
    "SubmitInfoToEmail",
    "ExtMetaScriptLinkRT",
    "PctExtNullSelfRedirectHyperlinksRT"
]

target = "CLASS_LABEL"

# Check required columns
required_columns = all_features + [target]
missing = [col for col in required_columns if col not in df.columns]

if missing:
    raise ValueError(f"Missing columns: {missing}")

# Remove rows with missing values in required columns
df = df[required_columns].dropna()

X_url = df[url_features]
X_all = df[all_features]
y = df[target].astype(int)

# -----------------------------------
# 3. Split dataset
# -----------------------------------

X_url_train, X_url_test, y_train, y_test = train_test_split(
    X_url,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# Use the same split for 14-feature model
X_all_train, X_all_test, _, _ = train_test_split(
    X_all,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

# -----------------------------------
# 4. Train both models
# -----------------------------------

url_model = RandomForestClassifier(
    n_estimators=300,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1
)

all_model = RandomForestClassifier(
    n_estimators=300,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1
)

url_model.fit(X_url_train, y_train)
all_model.fit(X_all_train, y_train)

# -----------------------------------
# 5. Evaluate models
# -----------------------------------

def evaluate_model(name, model, X_test, y_test):

    predictions = model.predict(X_test)

    accuracy = accuracy_score(y_test, predictions)
    precision = precision_score(y_test, predictions)
    recall = recall_score(y_test, predictions)
    f1 = f1_score(y_test, predictions)

    print(f"\n========== {name} ==========")
    print(f"Accuracy : {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall   : {recall:.4f}")
    print(f"F1 Score : {f1:.4f}")

    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, predictions))

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            target_names=["Legitimate", "Phishing"]
        )
    )

    return {
        "Accuracy": accuracy,
        "Precision": precision,
        "Recall": recall,
        "F1 Score": f1
    }


url_results = evaluate_model(
    "URL-ONLY MODEL (6 FEATURES)",
    url_model,
    X_url_test,
    y_test
)

all_results = evaluate_model(
    "FULL MODEL (14 FEATURES)",
    all_model,
    X_all_test,
    y_test
)

# -----------------------------------
# 6. Compare results
# -----------------------------------

comparison = pd.DataFrame(
    [url_results, all_results],
    index=["URL-only (6 features)", "Full (14 features)"]
)

print("\n========== MODEL COMPARISON ==========")
print(comparison.round(4))

# -----------------------------------
# 7. Save URL-only model
# -----------------------------------

joblib.dump(
    url_model,
    os.path.join(BASE_DIR, "url_only_rf_model.pkl")
)

joblib.dump(
    url_features,
    os.path.join(BASE_DIR, "url_only_features.pkl")
)

print("\nURL-only model saved successfully!")
