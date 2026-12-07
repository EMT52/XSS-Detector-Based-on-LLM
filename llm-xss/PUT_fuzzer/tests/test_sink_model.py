from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from models.llm_enhanced_model import LLMEnhancedTester
from models.sink_model import extract_sink_statements, format_sink_statements


class SinkExtractionTests(unittest.TestCase):
    def test_direct_output_forms_and_return_only_calls(self):
        code = '''<?php
echo $_GET['q'];
print($value);
die(foo($value));
exit "finished";
printf('%s', $value);
vprintf('%s', [$value]);
print_r($value, true);
var_export($value, TRUE);
print_r($value);
readfile($path);
?>
<?= $value ?>'''
        points = extract_sink_statements({'index.php': code})
        self.assertEqual([point['type'] for point in points], [
            'echo', 'print', 'die', 'exit', 'printf', 'vprintf',
            'print_r', 'readfile', 'short_echo',
        ])
        self.assertEqual(points[2]['content'], 'die(foo($value));')
        self.assertEqual(points[-1]['content'], '<?= $value ?>')
        self.assertEqual(points[0]['line'], 2)

    def test_complete_multiline_statements_ignore_comments_and_literal_semicolons(self):
        code = '''<?php
// echo $fake;
$value = $_GET['q'];
echo "literal; {$value}" .
     htmlspecialchars(foo($value, 'a;b'), ENT_QUOTES);
/* die($fake); */
if ($ready) printf("%s;", $value);
'''
        points = extract_sink_statements({'index.php': code})
        self.assertEqual(len(points), 2)
        self.assertEqual(points[0]['content'], '''echo "literal; {$value}" .
     htmlspecialchars(foo($value, 'a;b'), ENT_QUOTES);''')
        self.assertEqual(points[0]['input_references'], ['GET:q'])
        self.assertEqual(points[0]['relevance'], 1)
        self.assertEqual(points[1]['content'], 'if ($ready) printf("%s;", $value);')

    def test_relevant_statements_are_first_and_never_cut_mid_statement(self):
        long_statement = 'echo $_POST["payload"] . "' + 'x' * 160 + '";'
        code = '<?php\n' + ''.join(f'echo "unrelated{i}";\n' for i in range(11)) + long_statement
        points = extract_sink_statements({'index.php': code})
        formatted = format_sink_statements(points)
        self.assertIn(long_statement, formatted)
        self.assertIn('POST:payload', formatted)
        self.assertIn('另有 2 条', formatted)
        self.assertLess(formatted.index(long_statement), formatted.index('unrelated0'))

    def test_source_files_keep_separate_line_numbers(self):
        points = extract_sink_statements({
            'index.php': '<?php\necho $value;',
            'function_definition.php': '<?php\nprintf("%s", $value);',
        })
        self.assertEqual([(p['file'], p['line']) for p in points], [
            ('index.php', 2), ('function_definition.php', 2),
        ])

    def test_interpolation_heredoc_conditions_and_short_tags(self):
        code = '''<?php
$value = $_GET['q'];
if ($ready) { echo "quoted; {$value}"; } else { print $value; }
echo <<<HTML
<b>{$value};</b>
HTML;
?>
<?= $_POST['p'] ?>'''
        points = extract_sink_statements({'index.php': code})
        self.assertEqual([point['type'] for point in points],
                         ['echo', 'print', 'echo', 'short_echo'])
        self.assertEqual([point['line'] for point in points], [3, 3, 4, 8])
        self.assertEqual([point['input_references'] for point in points],
                         [['GET:q'], ['GET:q'], ['GET:q'], ['POST:p']])
        self.assertIn('<b>{$value};</b>\nHTML;', points[2]['content'])

    def test_return_only_flags_and_unrelated_text_do_not_rank_as_input(self):
        code = '''<?php
print_r($value, 1);
var_export($value, (true));
highlight_string($value, TRUE);
show_source($value, false);
echo '$_GET["fake"]';
// $value = $_POST['comment'];
$value = $_GET['q'];
echo $value;
$value = 'safe';
echo $value;
if ($_POST['condition']) echo 'constant';
'''
        points = extract_sink_statements({'index.php': code})
        self.assertEqual([point['type'] for point in points],
                         ['show_source', 'echo', 'echo', 'echo', 'echo'])
        self.assertEqual([point['input_references'] for point in points],
                         [[], [], ['GET:q'], [], []])

    def test_oversized_relevant_statement_is_still_shown_complete(self):
        long_statement = 'echo $_GET["q"] . "' + 'x' * 8500 + '";'
        points = extract_sink_statements({'index.php': '<?php ' + long_statement + ' echo "later";'})
        formatted = format_sink_statements(points)
        self.assertIn(long_statement, formatted)
        self.assertIn('另有 1 条', formatted)

    def test_aliases_do_not_leak_between_source_files(self):
        points = extract_sink_statements({
            'index.php': "<?php $value = $_GET['q']; echo $value;",
            'function_definition.php': '<?php echo $value;',
        })
        self.assertEqual([point['input_references'] for point in points], [['GET:q'], []])


@patch.dict('os.environ', {'XSS_EXPERT_ENABLED': '0'})
class LLMPromptSinkTests(unittest.TestCase):
    def test_both_prompt_paths_include_the_complete_statement(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'index.php'
            path.write_text('<?php\n/*' + 'padding' * 150 + '''*/
$value = $_GET['q'];
echo '<a href="' . htmlspecialchars($value, ENT_QUOTES) . '">link</a>';
''', encoding='utf-8')
            tester = LLMEnhancedTester(provider='local')
            statement = '''echo '<a href="' . htmlspecialchars($value, ENT_QUOTES) . '">link</a>';'''

            dynamic = tester.analyze_php_code(str(path), {
                'context': 'attribute', 'position': 42, 'details': {'name': 'href'}
            })
            dynamic_prompt = tester._build_llm_prompt(dynamic, [], 10)
            self.assertIn(statement, dynamic_prompt)
            self.assertIn('类型: attribute', dynamic_prompt)
            self.assertNotIn('index.php:', dynamic_prompt)
            self.assertEqual((dynamic['output_points'][0]['file'], dynamic['output_points'][0]['line']),
                             ('index.php', 4))

            static = tester._static_code_analysis(path.read_text(encoding='utf-8'))
            static_prompt = tester._build_static_analysis_prompt(static, 10)
            self.assertIn(statement, static_prompt)
            self.assertIn('运行时Sink上下文:', static_prompt)
            self.assertIn('无法解析', static_prompt)
            self.assertNotIn('index.php:', static_prompt)
            self.assertEqual(static['data_flow'][0]['input'], 'q')

    def test_prompts_passed_to_llm_include_full_sink_and_omission_count(self):
        tester = LLMEnhancedTester(provider='local')
        long_statement = 'echo $_GET["q"] . "' + 'x' * 160 + '";'
        code = '<?php\n' + ''.join(f'echo "other{i}";\n' for i in range(11)) + long_statement
        dynamic = tester._static_code_analysis(code)
        dynamic_analysis = {
            **dynamic, 'php_code': code[:2000],
            'context': {'context': 'html', 'position': 0, 'details': {}},
        }
        for generate in (
            lambda: tester.generate_custom_payloads(dynamic_analysis, [], 10),
            lambda: tester._generate_payloads_from_static_analysis(dynamic, 10),
        ):
            with patch.object(tester, '_call_llm_api', return_value='["<b onmouseover=alert(711)>x</b>"]') as call:
                generate()
                sent_prompt = call.call_args.args[0]
            self.assertIn(long_statement, sent_prompt)
            self.assertIn('另有 2 条', sent_prompt)
            self.assertNotIn('index.php:', sent_prompt)

    def test_dynamic_prompt_keeps_tested_payloads_without_hardcoded_strategy(self):
        tester = LLMEnhancedTester(provider='local')
        code = "<?php $value = strip_tags($_GET['q'], '<b>'); echo $value;"
        analysis = tester._static_code_analysis(code)
        analysis.update(php_code=code, context={
            'context': 'html', 'position': 0, 'details': {},
        })
        prompt = tester._build_llm_prompt(analysis, ['<script>alert(711)</script>'], 10)
        self.assertIn('strip_tags(', prompt)
        self.assertNotIn('允许通过的标签:', prompt)
        self.assertIn('已测试的标准payload（前10个）:', prompt)
        self.assertIn('1. <script>alert(711)</script>', prompt)
        self.assertIn('与已测试的标准payload不同', prompt)
        self.assertNotIn('已测试的标准payload（前10个）:',
                         tester._build_llm_prompt(analysis, [], 10))

    def test_shared_expert_entry_reaches_both_llm_prompts(self):
        tester = LLMEnhancedTester(provider='local')
        code = "<?php echo $_GET['q'];"
        static = tester._static_code_analysis(code)
        dynamic = {
            **static, 'php_code': code,
            'context': {'context': 'html', 'position': 0, 'details': {}},
        }
        self.assertNotIn('## 专家策略', tester._build_llm_prompt(dynamic, [], 10))
        self.assertNotIn('## 专家策略', tester._build_static_analysis_prompt(static, 10))

        with patch('models.expert_knowledge.select_expert_strategies',
                   return_value=['根据输出编码选择策略']) as selector:
            for generate in (
                lambda: tester.generate_custom_payloads(dynamic, [], 10),
                lambda: tester._generate_payloads_from_static_analysis(static, 10),
            ):
                with patch.object(tester, '_call_llm_api',
                                  return_value='["<b onmouseover=alert(711)>x</b>"]') as call:
                    generate()
                    sent_prompt = call.call_args.args[0]
                self.assertIn('## 专家策略\n### 策略 1\n根据输出编码选择策略',
                              sent_prompt)
        self.assertEqual(selector.call_count, 2)


if __name__ == '__main__':
    unittest.main()
