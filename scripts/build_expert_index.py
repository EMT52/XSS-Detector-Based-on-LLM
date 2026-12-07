#!/usr/bin/env python3
"""Build a committed LlamaIndex index from reviewed JSON knowledge records."""

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / 'llm-xss' / 'PUT_fuzzer'))

from models import knowledge_store  # noqa: E402


def main():
    from llama_index.core import VectorStoreIndex
    from llama_index.core.schema import TextNode

    root = knowledge_store.knowledge_dir()
    records = knowledge_store.load_records(root)
    if not records:
        print('No knowledge records; no index was created.')
        return 0
    directory = knowledge_store.index_dir()
    directory.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix='expert-index-', dir=directory.parent))
    backup = directory.with_name(directory.name + '.previous')
    try:
        nodes = [TextNode(id_=record_id, text=knowledge_store.retrieval_text(records[record_id]),
                          metadata={'knowledge_id': record_id,
                                    'source_file': records[record_id]['_source']})
                 for record_id in sorted(records)]
        embed = knowledge_store.embedding_model()
        index = VectorStoreIndex(nodes, embed_model=embed, show_progress=False)
        index.set_index_id('expert-strategy-index')
        index.storage_context.persist(persist_dir=str(temporary))
        manifest = knowledge_store.expected_manifest(root, records)
        (temporary / 'manifest.json').write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        temporary.chmod(0o755)
        if os.geteuid() == 0:
            uid = int(os.environ.get('XSS_UID', '1000'))
            gid = int(os.environ.get('XSS_GID', '1000'))
            for path in [temporary, *temporary.rglob('*')]:
                os.chown(path, uid, gid)
        if backup.exists():
            shutil.rmtree(backup)
        if directory.exists():
            os.replace(directory, backup)
        os.replace(temporary, directory)
        if backup.exists():
            shutil.rmtree(backup)
        print(f'Built {len(records)} knowledge nodes in {directory}')
        print(f'Source SHA-256: {manifest["source_sha256"]}')
        return 0
    except Exception:
        if backup.exists() and not directory.exists():
            os.replace(backup, directory)
        raise
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


if __name__ == '__main__':
    raise SystemExit(main())
