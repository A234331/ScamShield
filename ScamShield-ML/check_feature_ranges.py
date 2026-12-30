
import pandas as pd

df = pd.read_csv(
    r"C:\Users\Friends\OneDrive\Desktop\javaproject\ScamShield-ML\Phishing_Legitimate_full.csv"
)

features = [
    "PathLevel",
    "UrlLength",
    "NumDash",
    "NumQueryComponents",
    "NumNumericChars",
    "PathLength"
]

for feature in features:

    print("\nFeature:", feature)

    print(
        df.groupby("CLASS_LABEL")[feature]
        .describe()
        .round(2)
    )

print("\n--- Sample Legitimate Records ---")

print(
    df[df["CLASS_LABEL"] == 0][
        features
    ].head(5).to_string(index=False)
)

print("\n--- Sample Phishing Records ---")

print(
    df[df["CLASS_LABEL"] == 1][
        features
    ].head(5).to_string(index=False)
)

