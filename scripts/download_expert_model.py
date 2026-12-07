#!/usr/bin/env python3
"""Download the pinned FastEmbed ONNX model into the ignored local cache."""

import os
import importlib.util
from pathlib import Path
from urllib.request import urlopen

PROJECT = Path(__file__).resolve().parents[1]
module_path = PROJECT / 'llm-xss' / 'PUT_fuzzer' / 'models' / 'knowledge_store.py'
spec = importlib.util.spec_from_file_location('knowledge_store', module_path)
knowledge_store = importlib.util.module_from_spec(spec)
spec.loader.exec_module(knowledge_store)


FILES = (
    'config.json', 'model_optimized.onnx', 'ort_config.json',
    'special_tokens_map.json', 'tokenizer.json', 'tokenizer_config.json', 'vocab.txt',
)


def main():
    destination = knowledge_store.model_path()
    destination.mkdir(parents=True, exist_ok=True)
    base = (f'https://huggingface.co/{knowledge_store.MODEL_REPOSITORY}/resolve/'
            f'{knowledge_store.MODEL_REVISION}')
    for name in FILES:
        target = destination / name
        if target.exists() and target.stat().st_size:
            print(f'Already present: {name}')
            continue
        temporary = target.with_suffix(target.suffix + '.part')
        print(f'Downloading {name}...', flush=True)
        try:
            with urlopen(f'{base}/{name}', timeout=60) as source, temporary.open('wb') as output:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    output.write(chunk)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
    if not knowledge_store.model_file_valid():
        (destination / 'model_optimized.onnx').unlink(missing_ok=True)
        raise RuntimeError('Downloaded model checksum mismatch; retry the download')
    print(f'Pinned model ready: {destination}')


if __name__ == '__main__':
    main()
