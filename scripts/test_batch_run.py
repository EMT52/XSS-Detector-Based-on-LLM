"""Checks for batch result accounting and resume input paths."""

import json
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('batch_run', ROOT / 'batch_run.py')
batch_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(batch_run)
count_results = batch_run.count_results
source_path = batch_run.source_path


class BatchResultsTest(unittest.TestCase):
    def test_count_confirmed_findings_by_stage_and_incomplete_puts(self):
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / 'fuzzer.json'
            result.write_text(json.dumps({
                'vulnerable_files': {
                    'php-app/1/index.php': {'note': 'Vulnerability found by standard test'},
                    'php-app/2/index.php': {
                        'note': 'Vulnerability found by LLM', 'LLM_result': {'payloads_tested': 3}},
                },
                'safe_files': {
                    'php-app/3/index.php': {'note': 'Testing incomplete'},
                },
                'cant_parse_files': ['php-app/4/index.php'],
            }), encoding='utf-8')
            self.assertEqual(count_results(result, 4), (1, 1, 2, 1, 1))
            with self.assertRaisesRegex(RuntimeError, '预期 5 个'):
                count_results(result, 5)

    def test_failed_llm_requests_keep_confirmed_count_and_incomplete_status(self):
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory) / 'fuzzer.json'
            result.write_text(json.dumps({
                'vulnerable_files': {'app/1': {'standard_result': {'test_count': 2}}},
                'safe_files': {'app/2': {
                    'note': 'Testing incomplete',
                    'LLM_result': {'payloads_tested': 0, 'error': 'HTTPError: 400'},
                }},
                'cant_parse_files': [],
            }), encoding='utf-8')
            self.assertEqual(count_results(result, 2), (1, 0, 1, 0, 1))
            self.assertEqual(count_results(result, 2, llm_enabled=False), (1, 0, 1, 0, 0))
            data = json.loads(result.read_text())
            data['safe_files']['app/2']['LLM_result'] = {'payloads_tested': 2}
            data['safe_files']['app/2']['note'] = 'No vulnerability found'
            result.write_text(json.dumps(data), encoding='utf-8')
            self.assertEqual(count_results(result, 2), (1, 0, 0, 0, 0))
            data['safe_files'].clear()
            result.write_text(json.dumps(data), encoding='utf-8')
            self.assertEqual(count_results(result, 1), (1, None, 0, 0, 0))

    def test_windows_drive_path(self):
        self.assertEqual(source_path(r'D:\projects\app'), Path('/mnt/d/projects/app'))

    def test_isolated_web_link_uses_relative_target(self):
        with tempfile.TemporaryDirectory() as directory:
            web = Path(directory) / 'www'
            (web / 'php-app' / '1').mkdir(parents=True)
            test_root = Path(directory) / 'batch-test-root'
            with patch.object(batch_run, 'WEB_ROOT', web):
                batch_run.create_test_root(test_root)
            link = test_root / 'php-app'
            self.assertEqual(link.readlink(), Path('../www/php-app'))
            self.assertTrue((link / '1').is_dir())

    def test_shared_provider_and_model_have_no_silent_fallback(self):
        with patch.object(batch_run.subprocess, 'run') as run:
            run.return_value.returncode = 0
            run.return_value.stdout = json.dumps({
                'services': {'lab': {'environment': {
                    'XSS_LLM_PROVIDER': 'openai', 'XSS_LLM_MODEL': 'chosen-model',
                    'XSS_LLM_API_BASE': ''}}}})
            self.assertEqual(batch_run.configured_llm_settings(), {
                'provider': 'openai', 'model': 'chosen-model', 'api_base': ''})
            run.return_value.stdout = json.dumps({
                'services': {'lab': {'environment': {
                    'XSS_LLM_PROVIDER': 'openai', 'XSS_LLM_MODEL': ''}}}})
            with self.assertRaisesRegex(RuntimeError, 'XSS_LLM_MODEL'):
                batch_run.configured_llm_settings()
            run.return_value.stdout = json.dumps({
                'services': {'lab': {'environment': {
                    'XSS_LLM_PROVIDER': 'unknown', 'XSS_LLM_MODEL': 'x'}}}})
            with self.assertRaisesRegex(RuntimeError, 'XSS_LLM_PROVIDER'):
                batch_run.configured_llm_settings()


if __name__ == '__main__':
    unittest.main()
