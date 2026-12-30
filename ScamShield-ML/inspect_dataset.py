
import pandas as pd

df = pd.read_csv(
    r"C:\Users\Friends\OneDrive\Desktop\javaproject\ScamShield-ML\Phishing_Legitimate_full.csv"
)

selected_features = [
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

print("Dataset Shape:", df.shape)

print("\n--- Feature Statistics ---")
print(df[selected_features].describe().round(3).T)

print("\n--- First 5 Records ---")
print(df[selected_features].head())

print("\n--- Feature Statistics by Class ---")
print(
    df.groupby("CLASS_LABEL")[selected_features]
    .mean()
    .round(3)
    .T
)
print("\n--- Dataset Column Names ---")
print(df.columns.tolist())
print("\n--- Dataset Sample Records ---")
print(df[[
    "PathLevel",
    "UrlLength",
    "NumDash",
    "PctExtHyperlinks",
    "PctExtResourceUrls",
    "InsecureForms",
    "PctNullSelfRedirectHyperlinks",
    "FrequentDomainNameMismatch",
    "SubmitInfoToEmail",
    "ExtMetaScriptLinkRT",
    "PctExtNullSelfRedirectHyperlinksRT",
    "CLASS_LABEL"
]].sample(10, random_state=42).to_string(index=False))
