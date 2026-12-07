"""Shared, staged expert retrieval for both PHP LLM prompt branches."""

import logging
import os
import re
import threading
from typing import Dict, List

from . import knowledge_store


logger = logging.getLogger(__name__)
_LOCK = threading.Lock()
_INDEX_CACHE = {}
_FUNCTION_RE = re.compile(r'(?<![\w$])([A-Za-z_][\w]*)\s*\(')
_MAX_STRATEGY_CHARS = 8000


def _setting(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, default))
    except ValueError as exc:
        raise knowledge_store.KnowledgeError(f'{name} must be a positive integer') from exc
    if value < 1:
        raise knowledge_store.KnowledgeError(f'{name} must be positive')
    return value


def _features(analysis: Dict) -> Dict:
    points = analysis.get('output_points') or []
    code = '\n'.join(str(part) for part in (
        analysis.get('php_code', ''), analysis.get('function_code', ''),
        *(point.get('content', '') for point in points),
    ))
    lower = code.lower()
    functions = {match.lower() for match in _FUNCTION_RE.findall(code)}
    functions.update(str(item.get('function', '')).lower()
                     for item in analysis.get('sanitizers', []))
    functions.update(str(item).lower() for item in analysis.get('encoding_functions', []))
    functions.update(str(item.get('type', '')).lower()
                     for item in analysis.get('filters', []))
    context = analysis.get('context') or {}
    runtime_context = str(context.get('context', '')).lower() if isinstance(context, dict) else ''
    technologies = {'php'}
    markers = {
        'node': ('req.params', 'res.status(', 'res.send('),
        'client_router': ('this.$route', 'window.location.href'),
        'ejs': ('<%-',), 'twig': ('| raw', '{{'), 'blade': ('{!!',),
        'go': ('strings.', 'func ('), 'svg': ('<svg', '<animate'),
        'markdown': ('markdown', 'info-string'), 'react': ('dangerouslysetinnerhtml',),
    }
    technologies.update(name for name, needles in markers.items()
                        if any(needle in lower for needle in needles))
    return {
        'code': lower,
        'functions': functions,
        'terms': lower,
        'patterns': {key.lower() for key, value in
                     (analysis.get('code_patterns') or {}).items() if value},
        'contexts': {runtime_context} if runtime_context and runtime_context != 'unknown' else set(),
        'sink_types': {str(point.get('type', '')).lower() for point in points},
        'technologies': technologies,
    }


def _matches_any(group: str, values: List[str], features: Dict) -> bool:
    if group == 'terms':
        return any(value.lower() in features['terms'] for value in values)
    return any(value.lower() in features.get(group, set()) for value in values)


def _hard_match(requirements: Dict, features: Dict) -> bool:
    for group, values in requirements.items():
        if not values:
            continue
        if group == 'functions':
            if not all(_matches_any(group, [value], features) for value in values):
                return False
        elif group == 'all_terms':
            if not all(value.lower() in features['terms'] for value in values):
                return False
        elif not _matches_any(group, values, features):
            return False
    return True


def _tier(record: Dict, features: Dict) -> str:
    if not _hard_match(record['hard_requirements'], features):
        return 'excluded'
    groups = [_matches_any(group, values, features)
              for group, values in record['soft_triggers'].items() if values]
    if not groups:
        return 'fallback'
    if all(groups):
        return 'strict'
    if any(groups):
        return 'partial'
    return 'fallback'


def _query(analysis: Dict, features: Dict) -> str:
    parts = [
        'PHP XSS 输出与输入分析',
        '函数: ' + ', '.join(sorted(features['functions'])[:25]),
        '代码特征: ' + ', '.join(sorted(features['patterns'])),
        '输出类型: ' + ', '.join(sorted(features['sink_types'])),
    ]
    if features['contexts']:
        parts.append('已解析上下文: ' + ', '.join(sorted(features['contexts'])))
    for point in (analysis.get('output_points') or [])[:3]:
        parts.append('输出语句: ' + str(point.get('content', ''))[:500])
    return '\n'.join(parts)


def _rank(index, query: str, count: int) -> Dict[str, float]:
    nodes = index.as_retriever(similarity_top_k=count).retrieve(query)
    return {node.node.node_id: float(node.score or 0.0) for node in nodes}


def _get_index(root, records):
    directory = knowledge_store.index_dir()
    knowledge_store.verify_manifest(root, records)
    manifest = knowledge_store.expected_manifest(root, records)
    key = (str(directory), manifest['source_sha256'], manifest['model'],
           manifest['llama_index_core'], manifest['fastembed'])
    with _LOCK:
        if key not in _INDEX_CACHE:
            _INDEX_CACHE.clear()
            _INDEX_CACHE[key] = knowledge_store.load_index(root, records)
        return _INDEX_CACHE[key]


def select_expert_strategies(analysis: Dict) -> List[str]:
    """Return complete, applicable strategy texts in tier then vector order."""
    if os.environ.get('XSS_EXPERT_ENABLED', '1').lower() in {'0', 'false', 'no'}:
        return []
    root = knowledge_store.knowledge_dir()
    records = knowledge_store.load_records(root)
    if not records:
        return []
    top_k = _setting('XSS_EXPERT_TOP_K', 3)
    min_candidates = _setting('XSS_EXPERT_MIN_CANDIDATES', 6)
    features = _features(analysis)
    tiers = {name: [] for name in ('strict', 'partial', 'fallback')}
    for record_id, record in records.items():
        tier = _tier(record, features)
        if tier != 'excluded':
            tiers[tier].append(record_id)

    if not any(tiers.values()):
        knowledge_store.verify_manifest(root, records)
        logger.info('Expert retrieval: no applicable candidates')
        return []

    # Expand the candidate pool until it meets the requested floor. The final
    # selection still prefers stricter tiers and never exceeds top_k.
    candidate_ids = list(tiers['strict'])
    searched_tiers = ['strict']
    for name in ('partial', 'fallback'):
        if len(candidate_ids) >= max(min_candidates, top_k):
            break
        if not tiers[name]:
            continue
        candidate_ids.extend(tiers[name])
        searched_tiers.append(name)

    index = _get_index(root, records)
    scores = _rank(index, _query(analysis, features), len(records))
    selected = []
    total_chars = 0
    for name in searched_tiers:
        for record_id in sorted(tiers[name], key=lambda rid: (-scores.get(rid, -1.0), rid)):
            if len(selected) >= top_k:
                break
            strategy = f'[{record_id}] 经验提示（请先核对适用条件）：{records[record_id]["summary"]}'
            if total_chars + len(strategy) > _MAX_STRATEGY_CHARS:
                logger.info('Skipping oversized expert strategy %s', record_id)
                continue
            selected.append(strategy)
            total_chars += len(strategy)
        if len(selected) >= top_k:
            break
    # A length cap can exclude otherwise eligible records. In that case,
    # widen the pool once more to fill the remaining prompt slots.
    if len(selected) < top_k:
        for name in ('partial', 'fallback'):
            if name in searched_tiers or not tiers[name]:
                continue
            searched_tiers.append(name)
            candidate_ids.extend(tiers[name])
            for record_id in sorted(tiers[name], key=lambda rid: (-scores.get(rid, -1.0), rid)):
                strategy = f'[{record_id}] 经验提示（请先核对适用条件）：{records[record_id]["summary"]}'
                if total_chars + len(strategy) > _MAX_STRATEGY_CHARS:
                    continue
                selected.append(strategy)
                total_chars += len(strategy)
                if len(selected) >= top_k:
                    break
            if len(selected) >= top_k:
                break
    selected_ids = [item.split(']')[0][1:] for item in selected]
    logger.info('Expert retrieval: strict=%d partial=%d fallback=%d min_candidates=%d pool=%d tiers=%s selected=%s scores=%s',
                *(len(tiers[name]) for name in ('strict', 'partial', 'fallback')),
                min_candidates, len(candidate_ids), searched_tiers, selected_ids,
                {rid: round(scores.get(rid, 0), 4) for rid in selected_ids})
    return selected


def format_expert_strategies(analysis: Dict, return_ids: bool = False):
    """Build the optional section shared by the dynamic and static prompts."""
    strategies = select_expert_strategies(analysis)
    if not strategies:
        return ('', []) if return_ids else ''
    sections = [f'### 策略 {index}\n{strategy}' for index, strategy in enumerate(strategies, 1)]
    section = '## 专家策略\n' + '\n\n'.join(sections)
    if return_ids:
        ids = [match.group(1) for strategy in strategies
               if (match := re.match(r'^\[([^\]]+)\]', strategy))]
        return section, ids
    return section
