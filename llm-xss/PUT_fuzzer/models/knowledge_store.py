"""Validated, versioned JSON knowledge source and local LlamaIndex storage."""

import hashlib
import json
import os
from pathlib import Path
from typing import Dict, List, Tuple


DEFAULT_KNOWLEDGE_DIR = Path(__file__).resolve().parent.parent / 'knowledge'
INDEX_FORMAT = 2
DEFAULT_MODEL = 'BAAI/bge-small-zh-v1.5'
MODEL_REPOSITORY = 'Qdrant/bge-small-zh-v1.5'
MODEL_REVISION = '46fbe35fd4374a00fee7de77dfddaeb6dd6a2c59'
MODEL_SHA256 = '1294ea4b6331115a353d81f96b85e8c8d7fdcc284453d5b2fab5b016230aad38'
REBUILD_HINT = 'python3 scripts/build_expert_index.py'
_TRIGGER_GROUPS = {'functions', 'terms', 'patterns', 'contexts', 'sink_types'}
_REQUIREMENT_GROUPS = {'functions', 'terms', 'all_terms', 'technologies', 'contexts'}


class KnowledgeError(RuntimeError):
    """The configured knowledge source or its index needs attention."""


def knowledge_dir() -> Path:
    return Path(os.environ.get('XSS_EXPERT_KNOWLEDGE_DIR', DEFAULT_KNOWLEDGE_DIR)).resolve()


def index_dir() -> Path:
    return Path(os.environ.get('XSS_EXPERT_INDEX_DIR', knowledge_dir() / 'index')).resolve()


def model_name() -> str:
    return os.environ.get('XSS_EXPERT_MODEL', DEFAULT_MODEL)


def model_cache_dir() -> Path:
    default = DEFAULT_KNOWLEDGE_DIR.parents[2] / '.docker-state' / 'embeddings'
    return Path(os.environ.get('XSS_EXPERT_MODEL_CACHE', default)).resolve()


def model_path() -> Path:
    return model_cache_dir() / f'qdrant-bge-small-zh-v1.5-{MODEL_REVISION[:12]}'


def model_file_valid() -> bool:
    path = model_path() / 'model_optimized.onnx'
    if not path.is_file():
        return False
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest() == MODEL_SHA256


def source_files(root: Path) -> List[Path]:
    files = sorted((root / 'strategies').glob('*.json'))
    extra = root / 'applicability.json'
    if extra.exists():
        files.append(extra)
    return files


def source_hash(root: Path) -> str:
    digest = hashlib.sha256()
    for path in source_files(root):
        digest.update(path.name.encode('utf-8'))
        digest.update(b'\0')
        # Git may normalize Windows CRLF files to LF when they are committed.
        # Both checkouts must resolve to the same manifest checksum.
        digest.update(path.read_bytes().replace(b'\r\n', b'\n'))
        digest.update(b'\0')
    return digest.hexdigest()


def _string_list(value, field: str, record_id: str) -> List[str]:
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise KnowledgeError(f'{record_id}: {field} must be a list of strings')
    return value


def _rule_groups(value, allowed, field: str, record_id: str) -> Dict[str, List[str]]:
    if not isinstance(value, dict) or set(value) - allowed:
        raise KnowledgeError(f'{record_id}: invalid {field} groups')
    return {key: _string_list(items, f'{field}.{key}', record_id)
            for key, items in value.items()}


def load_records(root: Path = None) -> Dict[str, Dict]:
    root = root or knowledge_dir()
    paths = sorted((root / 'strategies').glob('*.json'))
    records = {}
    inline_rules = {}
    for path in paths:
        try:
            items = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise KnowledgeError(f'Cannot read {path}: {exc}') from exc
        if not isinstance(items, list):
            raise KnowledgeError(f'{path}: expected a JSON array')
        for item in items:
            if not isinstance(item, dict):
                raise KnowledgeError(f'{path}: every entry must be an object')
            record_id = item.get('id')
            if not isinstance(record_id, str) or not record_id.strip():
                raise KnowledgeError(f'{path}: missing string id')
            if record_id in records:
                raise KnowledgeError(f'Duplicate knowledge ID: {record_id}')
            if not isinstance(item.get('summary'), str) or not item['summary'].strip():
                raise KnowledgeError(f'{record_id}: missing summary')
            if len(item['summary']) > 4000:
                raise KnowledgeError(f'{record_id}: strategy text exceeds 4000 characters')
            for key in ('tags', 'trigger_conditions', 'sources'):
                _string_list(item.get(key), key, record_id)
            if not isinstance(item.get('example_code'), str):
                raise KnowledgeError(f'{record_id}: example_code must be a string')
            records[record_id] = {**item, '_source': path.name}
            if 'applicability' in item:
                inline_rules[record_id] = item['applicability']

    rules_path = root / 'applicability.json'
    external_ids = set(records) - set(inline_rules)
    if external_ids and not rules_path.exists():
        raise KnowledgeError(f'Missing applicability rules: {rules_path}')
    rules = {}
    if rules_path.exists():
        try:
            rules = json.loads(rules_path.read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise KnowledgeError(f'Cannot read {rules_path}: {exc}') from exc
        if not isinstance(rules, dict) or set(rules) != external_ids:
            raise KnowledgeError('External applicability IDs must exactly match records without inline rules')
    for record_id, rule in {**rules, **inline_rules}.items():
        if not isinstance(rule, dict) or set(rule) - {'soft_triggers', 'hard_requirements'}:
            raise KnowledgeError(f'{record_id}: invalid applicability rule')
        records[record_id]['soft_triggers'] = _rule_groups(
            rule.get('soft_triggers', {}), _TRIGGER_GROUPS, 'soft_triggers', record_id)
        records[record_id]['hard_requirements'] = _rule_groups(
            rule.get('hard_requirements', {}), _REQUIREMENT_GROUPS,
            'hard_requirements', record_id)
    return records


def retrieval_text(record: Dict) -> str:
    """Embed the mechanism and reviewed search hints, never the example payload."""
    hints = [value for values in record['soft_triggers'].values() for value in values]
    return '\n'.join([record['summary'], '标签: ' + ', '.join(record['tags']),
                      '代码特征: ' + ', '.join(hints)])


def _backend_versions() -> Tuple[str, str]:
    from importlib.metadata import version
    return version('llama-index-core'), version('fastembed')


def expected_manifest(root: Path, records: Dict[str, Dict]) -> Dict:
    core, fastembed = _backend_versions()
    return {
        'format': INDEX_FORMAT,
        'source_sha256': source_hash(root),
        'model': model_name(),
        'model_revision': MODEL_REVISION,
        'llama_index_core': core,
        'fastembed': fastembed,
        'record_count': len(records),
    }


def embedding_model():
    from llama_index.embeddings.fastembed import FastEmbedEmbedding
    if model_name() != DEFAULT_MODEL:
        raise KnowledgeError(f'Unsupported local embedding model: {model_name()}')
    path = model_path()
    if not model_file_valid():
        raise KnowledgeError('Local embedding model missing or invalid. Run python3 scripts/download_expert_model.py')
    return FastEmbedEmbedding(model_name=model_name(), cache_dir=str(model_cache_dir()),
                              specific_model_path=str(path), threads=2)


def verify_manifest(root: Path, records: Dict[str, Dict]) -> None:
    directory = index_dir()
    manifest_file = directory / 'manifest.json'
    if not manifest_file.exists():
        raise KnowledgeError(f'Knowledge index missing: {directory}. Run {REBUILD_HINT}')
    try:
        actual = json.loads(manifest_file.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise KnowledgeError(f'Invalid knowledge manifest: {exc}. Run {REBUILD_HINT}') from exc
    expected = expected_manifest(root, records)
    if actual != expected:
        raise KnowledgeError(f'Knowledge index is stale or uses another model. Run {REBUILD_HINT}')


def load_index(root: Path, records: Dict[str, Dict], embedding=None):
    from llama_index.core import StorageContext, load_index_from_storage

    verify_manifest(root, records)
    directory = index_dir()
    try:
        storage = StorageContext.from_defaults(persist_dir=str(directory))
        return load_index_from_storage(storage, embed_model=embedding or embedding_model())
    except Exception as exc:
        raise KnowledgeError(f'Cannot load knowledge index: {exc}. Run {REBUILD_HINT}') from exc
