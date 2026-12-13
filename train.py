import re
from urllib.parse import unquote
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline


def clean_url(url: str) -> str:
    url = unquote(str(url).strip()).lower()
    url = re.sub(r"^https?://", "", url)
    url = re.sub(r"^www\.", "", url)
    return url.rstrip("/")


# 1. Load & preprocess the Kaggle PhiUSIIL dataset
df = pd.read_csv("PhiUSIIL_Phishing_URL_Dataset.csv")[["URL", "label"]].dropna()
df["clean_url"] = df["URL"].apply(clean_url)
df = df[df["clean_url"].str.len() > 3].drop_duplicates(subset=["clean_url"])

# PhiUSIIL uses 1 = Legitimate, 0 = Phishing -> invert so 1 = Phishing
X = df["clean_url"]
y = (df["label"] == 0).astype(int)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# 2. TF-IDF (character n-grams) + Random Forest pipeline
model = make_pipeline(
    TfidfVectorizer(analyzer="char", ngram_range=(3, 5), max_features=3000, sublinear_tf=True),
    RandomForestClassifier(
        n_estimators=100,
        max_depth=25,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
    ),
)

print("Training Random Forest model...")
model.fit(X_train, y_train)

print(f"Test Accuracy: {accuracy_score(y_test, model.predict(X_test)):.2%}")

# 3. Save compressed model.joblib
joblib.dump(model, "model.joblib", compress=3)
print("Saved model.joblib!")