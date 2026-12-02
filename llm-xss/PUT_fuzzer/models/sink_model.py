"""Extract complete PHP response-output statements for both LLM prompt paths."""

import json
import os
import subprocess
from typing import Dict, List


_TOKENIZE = r'''
$source = stream_get_contents(STDIN);
$tokens = token_get_all($source);
echo json_encode(array_map(function ($token) {
    return is_array($token) ? [token_name($token[0]), $token[1]] : $token;
}, $tokens));
'''

_TRIVIA = {'T_WHITESPACE', 'T_COMMENT', 'T_DOC_COMMENT'}
_DIRECT_OUTPUT_CALLS = {
    'printf', 'vprintf', 'var_dump', 'debug_zval_dump',
    'readfile', 'readgzfile', 'fpassthru', 'passthru', 'system',
}
_OPTIONAL_RETURN_CALLS = {
    'print_r', 'var_export', 'highlight_string', 'show_source',
}
_INPUT_VARIABLES = {'$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_SERVER'}


def _tokens(source: str) -> List[Dict]:
    """Use PHP's lexer so comments and quoted semicolons stay opaque."""
    process = subprocess.run(
        [os.environ.get('PHP7', 'php'), '-r', _TOKENIZE],
        input=source, text=True, encoding='utf-8', capture_output=True,
        check=True, timeout=15,
    )
    result = []
    offset = 0
    line = 1
    for raw in json.loads(process.stdout):
        kind, value = raw if isinstance(raw, list) else (raw, raw)
        result.append({
            'kind': kind, 'text': value, 'start': offset,
            'end': offset + len(value), 'line': line,
        })
        offset += len(value)
        line += value.count('\n')
    return result


def _call_is_output(tokens: List[Dict], index: int) -> bool:
    token = tokens[index]
    if token['kind'] != 'T_STRING':
        return False
    name = token['text'].lower()
    if name not in _DIRECT_OUTPUT_CALLS | _OPTIONAL_RETURN_CALLS:
        return False
    before = index - 1
    while before >= 0 and tokens[before]['kind'] in _TRIVIA:
        before -= 1
    if before >= 0 and tokens[before]['kind'] in {
        'T_FUNCTION', 'T_OBJECT_OPERATOR', 'T_DOUBLE_COLON', 'T_NEW',
    }:
        return False
    after = index + 1
    while after < len(tokens) and tokens[after]['kind'] in _TRIVIA:
        after += 1
    if after == len(tokens) or tokens[after]['kind'] != '(':
        return False
    if name not in _OPTIONAL_RETURN_CALLS:
        return True

    # These functions print by default, but a truthy second argument requests
    # a return value instead. Include variable flags because their value is unknown.
    depth = 0
    argument = 1
    second = []
    for current in tokens[after:]:
        kind = current['kind']
        if kind == '(':
            depth += 1
        elif kind == ')':
            depth -= 1
            if depth == 0:
                break
        elif kind == ',' and depth == 1:
            argument += 1
            continue
        elif argument == 2 and depth >= 1 and kind not in _TRIVIA:
            second.append(current['text'])
    return ''.join(second).lower() not in {'true', '1', '(true)', '(1)'}


def _sink_kind(tokens: List[Dict], index: int):
    token = tokens[index]
    if token['kind'] in {'T_ECHO', 'T_PRINT', 'T_EXIT', 'T_OPEN_TAG_WITH_ECHO'}:
        return 'short_echo' if token['kind'] == 'T_OPEN_TAG_WITH_ECHO' else token['text'].lower()
    if _call_is_output(tokens, index):
        return token['text'].lower()
    return None


def _code_tokens(tokens: List[Dict]) -> List[Dict]:
    return [token for token in tokens if token['kind'] not in _TRIVIA]


def _direct_references(tokens: List[Dict]) -> List[str]:
    """Read literal superglobal keys from code tokens, never comments or quotes."""
    code = _code_tokens(tokens)
    references = []
    for index, token in enumerate(code[:-3]):
        if token['kind'] != 'T_VARIABLE' or token['text'] not in _INPUT_VARIABLES:
            continue
        if (code[index + 1]['kind'] != '[' or
                code[index + 2]['kind'] != 'T_CONSTANT_ENCAPSED_STRING' or
                code[index + 3]['kind'] != ']'):
            continue
        quoted = code[index + 2]['text']
        if len(quoted) >= 2 and quoted[0] == quoted[-1] and quoted[0] in "'\"":
            references.append(f"{token['text'][2:]}:{quoted[1:-1]}")
    return list(dict.fromkeys(references))


def _alias_references(tokens: List[Dict], aliases: Dict[str, List[str]]) -> List[str]:
    references = []
    for token in _code_tokens(tokens):
        if token['kind'] == 'T_VARIABLE':
            references.extend(aliases.get(token['text'], []))
    return list(dict.fromkeys(references))


def _update_aliases(tokens: List[Dict], aliases: Dict[str, List[str]]) -> None:
    """Track only simple assignments, in source order, within each file."""
    code = _code_tokens(tokens)
    if len(code) < 3 or code[0]['kind'] != 'T_VARIABLE' or code[1]['kind'] != '=':
        return
    target = code[0]['text']
    references = _direct_references(code[2:]) or _alias_references(code[2:], aliases)
    if references:
        aliases[target] = references
    else:
        aliases.pop(target, None)


def extract_sink_statements(sources: Dict[str, str]) -> List[Dict]:
    """Return full output statements, ordered by file and source position.

    The token boundaries determine statements; input matching only ranks them
    for the prompt and is not a proof of a data flow or exploitability.
    """
    points = []
    for filename, source in sources.items():
        tokens = _tokens(source)
        aliases = {}
        start = None
        kinds = []
        sink_indices = []
        parentheses = 0
        brackets = 0
        literal_end = None
        literal_braces = 0

        def finish(end, end_index):
            nonlocal start, kinds, sink_indices
            if start is not None and kinds:
                statement = source[tokens[start]['start']:end].strip()
                sink_tokens = tokens[sink_indices[0]:end_index]
                direct = _direct_references(sink_tokens)
                indirect = _alias_references(sink_tokens, aliases)
                references = list(dict.fromkeys(direct + indirect))
                relevance = 2 if direct else 1 if indirect else 0
                points.append({
                    'type': ', '.join(dict.fromkeys(kinds)),
                    'content': statement,
                    'file': filename,
                    'line': tokens[start]['line'],
                    'input_references': references,
                    'relevance': relevance,
                })
            if start is not None:
                _update_aliases(tokens[start:end_index], aliases)
            start = None
            kinds = []
            sink_indices = []

        for index, token in enumerate(tokens):
            kind = token['kind']
            if kind == 'T_INLINE_HTML':
                finish(token['start'], index)
                continue
            if kind == 'T_OPEN_TAG':
                start = None
                kinds = []
                sink_indices = []
                continue
            if kind not in _TRIVIA and start is None:
                start = index
            # Interpolated PHP strings are multiple lexer tokens. Their braces
            # and identifiers are literal content, not statement boundaries.
            if literal_end is not None:
                if kind == literal_end and literal_braces == 0:
                    literal_end = None
                elif kind in {'T_CURLY_OPEN', 'T_DOLLAR_OPEN_CURLY_BRACES', '{'}:
                    literal_braces += 1
                elif kind == '}' and literal_braces:
                    literal_braces -= 1
                continue
            if kind in {'"', '`', 'T_START_HEREDOC'}:
                literal_end = 'T_END_HEREDOC' if kind == 'T_START_HEREDOC' else kind
                continue
            sink = _sink_kind(tokens, index)
            if sink:
                kinds.append(sink)
                sink_indices.append(index)
            if kind == '(':
                parentheses += 1
            elif kind == ')':
                parentheses = max(0, parentheses - 1)
            elif kind == '[':
                brackets += 1
            elif kind == ']':
                brackets = max(0, brackets - 1)
            elif kind == ';' and not parentheses and not brackets:
                finish(token['end'], index + 1)
            elif kind == 'T_CLOSE_TAG':
                finish(token['end'], index + 1)
            elif kind in {'{', '}'} and not parentheses and not brackets:
                finish(token['end'] if kind == '{' else token['start'], index + 1)
        finish(len(source), len(tokens))
    return points


def format_sink_statements(points: List[Dict], max_statements: int = 10,
                           max_characters: int = 8000) -> str:
    """Prioritize input-related statements without truncating selected ones."""
    ranked = sorted(enumerate(points), key=lambda item: (-item[1]['relevance'], item[0]))
    selected = []
    used = 0
    for _, point in ranked:
        if len(selected) >= max_statements:
            break
        references = ', '.join(point['input_references']) or '未识别到输入关联'
        section = (f"- 输出形式: {point['type']} | 关联输入: {references}"
                   f"\n~~~php\n{point['content']}\n~~~")
        candidate_count = len(selected) + 1
        candidate_omitted = len(points) - candidate_count
        candidate_header = f'检测到 {len(points)} 条输出语句；展示 {candidate_count} 条完整语句。'
        if candidate_omitted:
            candidate_header += f'另有 {candidate_omitted} 条因数量或提示词长度限制未展示。'
        candidate_size = len(candidate_header) + 1 + used + len(section) + len(selected)
        if selected and candidate_size > max_characters:
            break
        selected.append(section)
        used += len(section)
    if not points:
        return '未检测到明确的输出语句（这不代表不存在输出）。'
    omitted = len(points) - len(selected)
    header = f'检测到 {len(points)} 条输出语句；展示 {len(selected)} 条完整语句。'
    if omitted:
        header += f'另有 {omitted} 条因数量或提示词长度限制未展示。'
    return header + '\n' + '\n'.join(selected)
