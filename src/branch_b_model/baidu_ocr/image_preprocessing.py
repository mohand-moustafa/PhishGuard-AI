"""Small, explicit image preparation helpers."""

from pathlib import Path
from PIL import Image, ImageOps


def load_rgb_image(image_path):
    """Open an image safely and return an RGB PIL image."""
    image_path = Path(image_path)
    with Image.open(image_path) as image:
        return ImageOps.exif_transpose(image).convert("RGB")


def resize_image(image, max_side=1600):
    """Resize while preserving aspect ratio; do not enlarge small images."""
    if max_side is None:
        return image
    width, height = image.size
    longest = max(width, height)
    if longest <= max_side:
        return image
    scale = max_side / longest
    new_size = (max(1, round(width * scale)), max(1, round(height * scale)))
    return image.resize(new_size, Image.Resampling.LANCZOS)


def select_crop_region(image, crop_region="full", above_fold_ratio=0.40):
    """Return the full image or the top portion of a webpage screenshot."""
    if crop_region == "full":
        return image
    if crop_region != "above_fold":
        raise ValueError("crop_region must be 'full' or 'above_fold'.")
    width, height = image.size
    crop_height = max(1, round(height * above_fold_ratio))
    return image.crop((0, 0, width, crop_height))


def prepare_image(image_path, max_side=1600, crop_region="full",
                  above_fold_ratio=0.40):
    image = load_rgb_image(image_path)
    original_size = image.size
    image = select_crop_region(image, crop_region, above_fold_ratio)
    image = resize_image(image, max_side)
    return image, original_size
