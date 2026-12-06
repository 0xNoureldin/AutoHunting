import os
import traceback
from transformers import pipeline

from app.config import load_config


def load_model():
    try:
        config = load_config()
        hf_config = config.get("huggingface", {})
        model_config = hf_config.get("model", {})

        model_name = model_config.get("name", "bigcode/starpii")
        # The token comes from the environment (HUGGINGFACEHUB_API_TOKEN, or
        # HF_TOKEN as huggingface_hub names it), never from a committed file.
        # A token in config.yaml still works as a fallback for local setups.
        hf_token = (
            os.environ.get("HUGGINGFACEHUB_API_TOKEN")
            or os.environ.get("HF_TOKEN")
            or hf_config.get("token")
        )
        if hf_token and not os.environ.get("HUGGINGFACEHUB_API_TOKEN") and not os.environ.get("HF_TOKEN"):
            print("Warning: using the Hugging Face token from config.yaml -- move it to the HUGGINGFACEHUB_API_TOKEN env var")

        print(f"Loading model: {model_name}")

        if hf_token:
            print("Using Hugging Face token")
            return pipeline(
                "ner",
                model=model_name,
                aggregation_strategy="simple",
                token=hf_token,
            )

        print("Loading model WITHOUT authentication")
        return pipeline("ner", model=model_name, aggregation_strategy="simple")

    except Exception as e:
        print(f"❌ Error loading NER model: {e}")
        traceback.print_exc()
        return None