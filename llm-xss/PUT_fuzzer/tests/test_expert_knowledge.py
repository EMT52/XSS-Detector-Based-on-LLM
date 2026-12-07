import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from models import expert_knowledge, knowledge_store
from models.llm_enhanced_model import LLMEnhancedTester
from models.llm_enhanced_model import _with_failed_response
from models.output_model import record_llm_result


def record(record_id, summary):
    return {'id': record_id, 'summary': summary, 'tags': ['PHP'],
            'trigger_conditions': [], 'example_code': '', 'sources': ['local:test']}


class KnowledgeRetrievalTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / 'strategies').mkdir()
        self.env = patch.dict(os.environ, {
            'XSS_EXPERT_KNOWLEDGE_DIR': str(self.root),
            'XSS_EXPERT_INDEX_DIR': str(self.root / 'index'),
            'XSS_EXPERT_TOP_K': '3', 'XSS_EXPERT_MIN_CANDIDATES': '6',
            'XSS_EXPERT_ENABLED': '1',
        })
        self.env.start()
        self.addCleanup(self.env.stop)

    def write(self, rows, rules):
        (self.root / 'strategies' / 'example.json').write_text(
            json.dumps(rows), encoding='utf-8')
        (self.root / 'applicability.json').write_text(
            json.dumps(rules), encoding='utf-8')

    def test_json_array_allows_empty_triggers_and_rejects_duplicate_ids(self):
        self.write([record('A', 'first'), record('B', 'second')],
                   {'A': {}, 'B': {}})
        self.assertEqual(len(knowledge_store.load_records()), 2)
        self.write([record('A', 'first'), record('A', 'second')], {'A': {}})
        with self.assertRaisesRegex(knowledge_store.KnowledgeError, 'Duplicate'):
            knowledge_store.load_records()

    def test_new_strategy_can_keep_its_rules_in_one_file(self):
        original = record('old', 'existing knowledge')
        addition = {**record('new', 'new knowledge'), 'applicability': {
            'soft_triggers': {'functions': ['htmlentities']},
            'hard_requirements': {'functions': ['htmlentities']},
        }}
        self.write([original], {'old': {}})
        (self.root / 'strategies' / 'new.json').write_text(
            json.dumps([addition]), encoding='utf-8')
        records = knowledge_store.load_records()
        self.assertEqual(set(records), {'old', 'new'})
        self.assertEqual(records['new']['_source'], 'new.json')
        self.assertEqual(records['new']['hard_requirements']['functions'], ['htmlentities'])

        # A new record without either form of applicability must fail closed.
        addition.pop('applicability')
        (self.root / 'strategies' / 'new.json').write_text(
            json.dumps([addition]), encoding='utf-8')
        with self.assertRaisesRegex(knowledge_store.KnowledgeError, 'External applicability IDs'):
            knowledge_store.load_records()

    def test_strict_then_partial_then_fallback_never_relaxes_hard_condition(self):
        self.write([record('strict', 'exact'), record('partial', 'some'),
                    record('fallback', 'general'), record('excluded', 'other framework')], {
            'strict': {'soft_triggers': {'functions': ['htmlentities'], 'terms': ['href']}},
            'partial': {'soft_triggers': {'functions': ['htmlentities'], 'terms': ['innerhtml']}},
            'fallback': {'soft_triggers': {'functions': ['strip_tags']}},
            'excluded': {'soft_triggers': {'functions': ['htmlentities']},
                         'hard_requirements': {'technologies': ['twig']}},
        })
        analysis = {'php_code': '<?php echo htmlentities($_GET["q"]) . "href";',
                    'sanitizers': [], 'filters': [], 'encoding_functions': [],
                    'output_points': [], 'code_patterns': {}}
        scores = {'excluded': .99, 'fallback': .9, 'partial': .8, 'strict': .1}
        with patch.object(expert_knowledge, '_get_index', return_value=object()), \
             patch.object(expert_knowledge, '_rank', return_value=scores):
            chosen = expert_knowledge.select_expert_strategies(analysis)
        self.assertEqual([s.split(']')[0][1:] for s in chosen],
                         ['strict', 'partial', 'fallback'])

    def test_min_candidates_controls_candidate_pool_not_prompt_limit(self):
        rows = [record(f'strict-{i}', f'exact {i}') for i in range(4)]
        rows.append(record('partial', 'related'))
        rules = {row['id']: {'soft_triggers': {'functions': ['htmlentities']}}
                 for row in rows[:4]}
        rules['partial'] = {'soft_triggers': {'functions': ['htmlentities'],
                                            'terms': ['absent']}}
        self.write(rows, rules)
        analysis = {'php_code': '<?php echo htmlentities($value);'}
        with patch.object(expert_knowledge, '_get_index', return_value=object()), \
             patch.object(expert_knowledge, '_rank', return_value={}), \
             self.assertLogs(expert_knowledge.logger, level='INFO') as logged:
            selected = expert_knowledge.select_expert_strategies(analysis)
        self.assertEqual(len(selected), 3)
        self.assertIn("pool=5 tiers=['strict', 'partial']", logged.output[-1])
        with patch.dict(os.environ, {'XSS_EXPERT_MIN_CANDIDATES': '3'}), \
             patch.object(expert_knowledge, '_get_index', return_value=object()), \
             patch.object(expert_knowledge, '_rank', return_value={}), \
             self.assertLogs(expert_knowledge.logger, level='INFO') as logged:
            self.assertEqual(len(expert_knowledge.select_expert_strategies(analysis)), 3)
        self.assertIn("pool=4 tiers=['strict']", logged.output[-1])

    def test_static_unknown_context_cannot_satisfy_context_hard_requirement(self):
        self.write([record('specific', 'attribute strategy'), record('general', 'general strategy')], {
            'specific': {'hard_requirements': {'contexts': ['attribute']}}, 'general': {},
        })
        static = {'php_code': '<?php echo $_GET["q"];', 'output_points': []}
        with patch.object(expert_knowledge, '_get_index', return_value=object()), \
             patch.object(expert_knowledge, '_rank', return_value={'specific': .9, 'general': .1}):
            self.assertEqual(len(expert_knowledge.select_expert_strategies(static)), 1)
            dynamic = {**static, 'context': {'context': 'attribute'}}
            self.assertEqual(len(expert_knowledge.select_expert_strategies(dynamic)), 2)

    def test_all_terms_requires_every_term(self):
        self.write([record('combined', 'two conditions')], {
            'combined': {'hard_requirements': {'all_terms': ['alpha', 'beta']}}
        })
        item = knowledge_store.load_records()['combined']
        self.assertEqual(expert_knowledge._tier(
            item, expert_knowledge._features({'php_code': 'alpha'})), 'excluded')
        self.assertEqual(expert_knowledge._tier(
            item, expert_knowledge._features({'php_code': 'alpha beta'})), 'fallback')

    def test_current_rules_exclude_unrelated_local_php_samples(self):
        records = knowledge_store.load_records(knowledge_store.DEFAULT_KNOWLEDGE_DIR)
        tester = LLMEnhancedTester(provider='local')
        path = (Path(__file__).resolve().parents[1] /
                'fixtures/standard-gap/1/index.php')
        analysis = tester._static_code_analysis(path.read_text())
        features = expert_knowledge._features(analysis)
        for record_id in ('XSS-KB-0016', 'XSS-KB-0022', 'XSS-KB-0025'):
            self.assertEqual(expert_knowledge._tier(records[record_id], features),
                             'excluded', record_id)
        inline_script = expert_knowledge._features({
            'php_code': '<script>const message = <?php echo $message; ?>;</script>'})
        self.assertEqual(expert_knowledge._tier(records['XSS-KB-0020'], inline_script),
                         'excluded')

    def test_both_actual_prompt_paths_receive_selected_strategy(self):
        self.write([record('exact', '核对 HTML 属性上下文后选择编码策略')], {'exact': {}})
        tester = LLMEnhancedTester(provider='local')
        code = '<?php echo $_GET["q"];'
        static = tester._static_code_analysis(code)
        dynamic = {**static, 'php_code': code,
                   'context': {'context': 'html', 'position': 0, 'details': {}}}
        with patch.object(expert_knowledge, '_get_index', return_value=object()), \
             patch.object(expert_knowledge, '_rank', return_value={'exact': 1.0}), \
             patch.object(tester, '_call_llm_api', return_value='["<b onmouseover=alert(711)>x</b>"]') as call:
            tester.generate_custom_payloads(dynamic, [], 1)
            self.assertIn('[exact] 经验提示', call.call_args.args[0])
            self.assertEqual(tester._expert_strategy_ids, ['exact'])
            tester._generate_payloads_from_static_analysis(static, 1)
            self.assertIn('[exact] 经验提示', call.call_args.args[0])
            self.assertEqual(tester._expert_strategy_ids, ['exact'])
            llm_result = _with_failed_response({
                'vulnerability_found': True, 'successful_payload': 'payload',
                'custom_payloads_generated': 1, 'custom_payloads_tested': 1,
            }, tester)
            output = {'safe_files': {'put.php': {'test_count': 0}},
                      'vulnerable_files': {}, 'cant_parse_files': []}
            record_llm_result(output, 'put.php', llm_result, 'local')
            self.assertEqual(output['vulnerable_files']['put.php']['LLM_result']['expert_strategy_ids'],
                             ['exact'])

    def test_missing_index_is_explicit_error_when_knowledge_is_present(self):
        self.write([record('A', 'strategy')], {'A': {}})
        with self.assertRaisesRegex(knowledge_store.KnowledgeError, 'index missing'):
            knowledge_store.verify_manifest(self.root, knowledge_store.load_records())

    def test_empty_knowledge_does_not_require_an_index(self):
        self.assertEqual(expert_knowledge.select_expert_strategies({'php_code': '<?php echo 1;'}), [])

    def test_source_edit_invalidates_manifest(self):
        self.write([record('A', 'original')], {'A': {}})
        records = knowledge_store.load_records()
        (self.root / 'index').mkdir()
        (self.root / 'index' / 'manifest.json').write_text(
            json.dumps(knowledge_store.expected_manifest(self.root, records)), encoding='utf-8')
        knowledge_store.verify_manifest(self.root, records)
        self.write([record('A', 'changed')], {'A': {}})
        with self.assertRaisesRegex(knowledge_store.KnowledgeError, 'stale'):
            knowledge_store.verify_manifest(self.root, knowledge_store.load_records())

    def test_model_change_invalidates_manifest(self):
        self.write([record('A', 'original')], {'A': {}})
        records = knowledge_store.load_records()
        (self.root / 'index').mkdir()
        (self.root / 'index' / 'manifest.json').write_text(
            json.dumps(knowledge_store.expected_manifest(self.root, records)), encoding='utf-8')
        with patch.dict(os.environ, {'XSS_EXPERT_MODEL': 'different-local-model'}):
            with self.assertRaisesRegex(knowledge_store.KnowledgeError, 'another model'):
                knowledge_store.verify_manifest(self.root, records)

    def test_source_hash_is_stable_across_git_line_ending_normalization(self):
        self.write([record('A', 'original')], {'A': {}})
        source = self.root / 'strategies' / 'example.json'
        source.write_bytes(b'[\r\n{"id":"A"}\r\n]')
        first = knowledge_store.source_hash(self.root)
        source.write_bytes(source.read_bytes().replace(b'\r\n', b'\n'))
        self.assertEqual(first, knowledge_store.source_hash(self.root))


if __name__ == '__main__':
    unittest.main()
