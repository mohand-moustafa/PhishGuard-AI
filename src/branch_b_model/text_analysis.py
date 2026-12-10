"""Text helpers shared by screenshot OCR and visual evidence analysis."""

from src.branch_b_model.baidu_ocr.text_analysis import normalize_text


def clean_text(text: str) -> str:
    return normalize_text(text)


def find_keywords(text: str, keywords: tuple[str, ...]) -> list[dict[str, str]]:
    normalized = clean_text(text)
    return [
        {"keyword": keyword}
        for keyword in keywords
        if clean_text(keyword) and clean_text(keyword) in normalized
    ]
