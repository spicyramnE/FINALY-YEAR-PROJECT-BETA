import argparse
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
try:
    from xgboost import XGBClassifier
    XGB_AVAILABLE = True
except Exception as e:
    XGB_AVAILABLE = False
    XGB_IMPORT_ERROR = e


def load_data(csv_path: Path, target_col: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    if target_col not in df.columns:
        raise ValueError(f"Target column '{target_col}' not found. Available: {df.columns.tolist()}")
    # Drop rows without target
    df = df.dropna(subset=[target_col])
    if df.empty:
        raise ValueError(
            f"Target column '{target_col}' is empty after dropping missing values. "
            "Please choose a target column with labels (e.g., --target 'Severity Level')."
        )
    return df


def summarize(name: str, y_test, preds, labels):
    acc = accuracy_score(y_test, preds)
    f1 = f1_score(y_test, preds, average="macro")
    print(f"\n=== {name} ===")
    print(f"Accuracy: {acc:.4f}  |  Macro F1: {f1:.4f}  |  Classes: {len(labels)}")
    if len(labels) <= 15:
        cm = confusion_matrix(y_test, preds, labels=labels)
        print("Confusion matrix:\n", cm)
        print(classification_report(y_test, preds, labels=labels, digits=3))
    else:
        print("Classification report skipped (too many classes).")


def main():
    parser = argparse.ArgumentParser(description="Train and evaluate attack type classifiers.")
    parser.add_argument(
        "--csv",
        type=Path,
        default=Path("ml/Attack_Dataset.csv"),
        help="Path to the CSV dataset",
    )
    parser.add_argument(
        "--target",
        type=str,
        default="Attack Type",
        help="Name of the target column in the CSV",
    )
    parser.add_argument("--test-size", type=float, default=0.2, help="Test split size")
    args = parser.parse_args()

    df = load_data(args.csv, args.target)

    # Combine all non-target columns into a single text field
    text_cols = [c for c in df.columns if c != args.target]
    X_text = df[text_cols].astype(str).agg(" ".join, axis=1)
    y = df[args.target].astype(str)

    vectorizer = TfidfVectorizer(
        max_features=40000,
        ngram_range=(1, 2),
        min_df=2,
        lowercase=True,
    )

    X_train, X_test, y_train, y_test = train_test_split(
        X_text, y, test_size=args.test_size, random_state=42, stratify=y
    )
    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    labels = np.unique(y)

    models = {
        "LogisticRegression": LogisticRegression(max_iter=3000, C=3.0, n_jobs=-1),
        "LinearSVC": LinearSVC(C=2.0),
        "SGDClassifier": SGDClassifier(loss="log_loss", max_iter=3000, alpha=1e-5),
    }

    if XGB_AVAILABLE:
        models["XGBoost"] = XGBClassifier(
            n_estimators=600,
            max_depth=8,
            learning_rate=0.05,
            subsample=0.9,
            colsample_bytree=0.9,
            objective="multi:softmax",
            eval_metric="mlogloss",
            random_state=42,
            n_jobs=-1
        )
    else:
        print("Skipping XGBoost (lib not available):", XGB_IMPORT_ERROR)

    for name, clf in models.items():
        clf.fit(X_train_vec, y_train)
        preds = clf.predict(X_test_vec)
        summarize(name, y_test, preds, labels)


if __name__ == "__main__":
    main()

