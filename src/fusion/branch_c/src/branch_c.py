import xgboost as xgb
import json
import os
import re
from pathlib import Path
import tempfile

import joblib
import pandas as pd

from src.baidu_ocr.config import OCRConfig
from src.baidu_ocr.image_preprocessing import prepare_image
from src.baidu_ocr.ocr_engine import (
    create_ocr_engine,
    predict_image,
)
from src.baidu_ocr.text_analysis import analyze_ocr_text


class BranchC:

    def __init__(self, config=None, load_ocr=True):

        self.base_dir = Path(__file__).resolve().parent
        self.model_dir = self.base_dir / "models"

        # Load trained artifacts
        self.model = xgb.XGBClassifier()
        self.model.load_model(str(self.model_dir / "xgb_ocr_model.json"))

        self.preprocessor = joblib.load(
            self.model_dir / "ocr_preprocessor.joblib"
        )

        self.label_encoder = joblib.load(
            self.model_dir / "label_encoder.joblib"
        )

        # Load threshold
        with open(
            self.model_dir / "threshold.json",
            "r",
            encoding="utf-8"
        ) as f:
            self.threshold = json.load(f)["threshold"]

        # Load feature schema
        with open(
            self.model_dir / "feature_schema.json",
            "r",
            encoding="utf-8"
        ) as f:
            self.feature_schema = json.load(f)

        # OCR configuration
        self.config = config

        if self.config is None:
            self.config = OCRConfig(
                output_dir=Path(os.environ.get(
                    "PHISHGUARD_BRANCH_C_OUTPUT_DIR",
                    str(Path(tempfile.gettempdir()) / "phishguard-branch-c"),
                ))
            )

        # Load OCR engine only when requested
        self.engine = None

        if load_ocr:
            self.engine = create_ocr_engine(
                config=self.config
            )

        print("Branch C initialized successfully!")

    def extract_features(self, extracted_text, detected_language=None):
        """
        Extract the exact 23 features expected by the trained model.
        """

        raw_text = str(extracted_text or "")

        # Extract base text features
        features = analyze_ocr_text(raw_text)

        # Match the URL feature logic used during training
        features["contains_url"] = int(
            bool(
                re.search(
                    r"(?:https?://|www\.)",
                    raw_text,
                    flags=re.IGNORECASE
                )
            )
        )

        # Build interaction features
        features["prize_and_payment"] = int(
            features["prize_winning_keyword_count"] > 0
            and features["financial_keyword_count"] > 0
        )

        features["credential_and_urgency"] = int(
            features["credential_keyword_count"] > 0
            and features["urgency_keyword_count"] > 0
        )

        features["credential_and_verification"] = int(
            features["credential_keyword_count"] > 0
            and features["verification_keyword_count"] > 0
        )

        features["sensitive_data_and_urgency"] = int(
            features["sensitive_data_keyword_count"] > 0
            and features["urgency_keyword_count"] > 0
        )

        # Preserve detected language
        if detected_language is None:
            detected_language = self.config.default_language

        features["detected_language"] = detected_language

        # Select and order exactly the training features
        feature_columns = self.feature_schema["feature_columns"]

        # Validate expected features
        missing_features = [
            col for col in feature_columns
            if col not in features
        ]

        if missing_features:
            raise ValueError(
                f"Missing expected features: {missing_features}"
            )

        features_df = pd.DataFrame(
            [{col: features[col] for col in feature_columns}]
        )

        return features_df


    def classify(self, features_df):
        """
        Predict phishing and legitimate probabilities
        using the trained XGBoost classifier.
        """

        # Apply the trained preprocessing pipeline
        processed_features = self.preprocessor.transform(
            features_df
        )

        # Get phishing class index
        phishing_label = self.label_encoder.transform(
            ["phishing"]
        )[0]

        phishing_index = list(
            self.model.classes_
        ).index(phishing_label)

        # Predict probabilities
        probabilities = self.model.predict_proba(
            processed_features
        )[0]

        phishing_probability = float(
            probabilities[phishing_index]
        )

        legitimate_probability = 1.0 - phishing_probability

        # Apply the validation-selected threshold
        prediction = (
            "phishing"
            if phishing_probability >= self.threshold
            else "legitimate"
        )

        return {
            "phishing_probability": phishing_probability,
            "legitimate_probability": legitimate_probability,
            "prediction": prediction,
            "threshold": self.threshold
        }


    def predict(self, screenshot_path, detected_language=None):
        """
        Run the complete Branch C pipeline:
        Screenshot -> Preprocessing -> Baidu OCR
        -> Feature Extraction -> XGBoost Classification.
        """

        # Validate screenshot path
        screenshot_path = Path(screenshot_path)

        if not screenshot_path.is_file():
            raise FileNotFoundError(
                f"Screenshot not found: {screenshot_path}"
            )

        # Load OCR engine if it has not been initialized
        if self.engine is None:
            self.engine = create_ocr_engine(
                config=self.config
            )

        # Step 1: Image preprocessing
        prepared_image, original_size = prepare_image(
            image_path=screenshot_path,
            max_side=self.config.resize_max_side,
            crop_region=self.config.crop_region,
            above_fold_ratio=self.config.above_fold_ratio
        )

        # Step 2: Run Baidu Unlimited-OCR
        ocr_result = predict_image(
            engine=self.engine,
            image=prepared_image,
            config=self.config
        )

        # Step 3: Extract text from OCR detections
        detections = ocr_result["detections"]

        extracted_text = "\n".join(
            detection["text"]
            for detection in detections
            if detection.get("text")
        )

        # Step 4: Extract the 23 classification features
        features_df = self.extract_features(
            extracted_text=extracted_text,
            detected_language=detected_language
        )

        # Step 5: Classify using XGBoost
        result = self.classify(features_df)

        # Return Branch C probabilities for Fusion
        return {
            "phishing_probability": result["phishing_probability"],
            "legitimate_probability": result["legitimate_probability"],
            "prediction": result["prediction"],
            "threshold": result["threshold"]
        }
