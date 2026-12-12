#!/usr/bin/env python3
"""Run the manual PHP experiment sequentially for projects on a WSL-mounted drive."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime
from zoneinfo import ZoneInfo


ROOT = Path(__file__).resolve().parent
RESULTS_ROOT = ROOT / 'llm-xss/results'
PREPARATION = ROOT / 'runs/preparation'
FUZZ_RESULT = ROOT / 'llm-xss/PUT_fuzzer/output/php-app.json'
WEB_ROOT = ROOT / '.docker-state/www'
CONTAINER_ROOT = Path('/workspace/XSS')


def source_path(value):
    if re.match(r'^[A-Za-z]:[\\/]', value):
        value = '/mnt/' + value[0].lower() + '/' + value[3:].replace('\\', '/')
    return Path(value).expanduser().resolve()


def container_path(path):
    return str(CONTAINER_ROOT / path.resolve().relative_to(ROOT))


def atomic_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=path.parent,
                                     prefix='.tmp-', delete=False) as stream:
        temp = Path(stream.name)
        try:
            json.dump(data, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def run_command(argv, cwd=ROOT):
    # Direct output preserves the carriage returns used by terminal progress bars.
    return subprocess.run(argv, cwd=cwd).returncode


def compose(*args):
    return ['docker', 'compose', 'exec', '-T', '--user', 'xss',
            '--workdir', str(CONTAINER_ROOT), 'lab', *map(str, args)]


SUPPORTED_PROVIDERS = {'qwen', 'ernie', 'zhipu', 'deepseek', 'openai', 'claude', 'local'}


def configured_llm_settings():
    """Read provider and model from the Compose environment used by manual runs."""
    process = subprocess.run(['docker', 'compose', 'config', '--format', 'json'],
                             cwd=ROOT, capture_output=True, text=True)
    if process.returncode:
        raise RuntimeError('无法读取 Docker Compose 配置；请检查 .env 和 compose.yaml')
    try:
        environment = json.loads(process.stdout)['services']['lab']['environment']
        provider = environment['XSS_LLM_PROVIDER']
        model = environment['XSS_LLM_MODEL']
        api_base = environment.get('XSS_LLM_API_BASE', '')
    except (ValueError, KeyError, TypeError) as exc:
        raise RuntimeError('Compose 配置缺少 XSS_LLM_PROVIDER 或 XSS_LLM_MODEL') from exc
    if not isinstance(provider, str) or provider.strip().lower() not in SUPPORTED_PROVIDERS:
        raise RuntimeError('请在 .env 中设置支持的 XSS_LLM_PROVIDER；批量实验已停止，未调用 LLM')
    if not isinstance(model, str) or not model.strip():
        raise RuntimeError('请先在 .env 中设置 XSS_LLM_MODEL；批量实验已停止，未调用 LLM')
    if not isinstance(api_base, str):
        raise RuntimeError('XSS_LLM_API_BASE 必须是字符串')
    return {'provider': provider.strip().lower(), 'model': model.strip(),
            'api_base': api_base.strip()}


def running_llm_settings():
    process = subprocess.run(compose('python', '-c',
                                     'import json,os; print(json.dumps({k:os.environ.get(k,"") for k in ("XSS_LLM_PROVIDER","XSS_LLM_MODEL","XSS_LLM_API_BASE")}))'),
                             cwd=ROOT, capture_output=True, text=True)
    if process.returncode:
        raise RuntimeError('无法读取容器的 LLM 配置')
    values = json.loads(process.stdout)
    return {'provider': values['XSS_LLM_PROVIDER'].strip().lower(),
            'model': values['XSS_LLM_MODEL'].strip(),
            'api_base': values['XSS_LLM_API_BASE'].strip()}


def find_preparation(before):
    new = set(PREPARATION.iterdir()) - before
    runs = [path for path in new if path.is_dir() and (path / 'manifest.json').is_file()]
    if len(runs) != 1:
        raise RuntimeError(f'无法唯一定位准备批次，找到 {len(runs)} 个；请检查 {PREPARATION}')
    return runs[0]


def count_results(path, expected, llm_enabled=True):
    data = json.loads(path.read_text(encoding='utf-8'))
    vulnerable = data.get('vulnerable_files')
    safe = data.get('safe_files')
    parse_errors = data.get('cant_parse_files')
    if not isinstance(vulnerable, dict) or not isinstance(safe, dict) or not isinstance(parse_errors, list):
        raise RuntimeError('fuzzer 结果缺少必要字段')
    if set(vulnerable) & set(safe):
        raise RuntimeError('同一 PUT 同时出现在检出和未检出列表')
    scanned = len(vulnerable) + len(safe) + len(parse_errors)
    if scanned != expected:
        raise RuntimeError(f'fuzzer 处理了 {scanned} 个 PUT，预期 {expected} 个')
    standard = sum('LLM_result' not in value for value in vulnerable.values())
    llm = len(vulnerable) - standard
    incomplete = len(parse_errors) + sum(
        value.get('note') == 'Testing incomplete' for value in safe.values())
    llm_failures = 0
    if llm_enabled:
        valid_responses = sum(
            isinstance(value.get('LLM_result'), dict)
            and not value['LLM_result'].get('error')
            and value['LLM_result'].get('payloads_tested', 0) > 0
            for value in (*vulnerable.values(), *safe.values())
        )
        llm_failures = sum(
            not isinstance(value.get('LLM_result'), dict)
            or bool(value['LLM_result'].get('error'))
            or not value['LLM_result'].get('payloads_tested', 0)
            for value in safe.values()
        )
        # Failed PUTs make the run incomplete, but do not erase confirmed findings.
        # No LLM response is expected when standard testing found every PUT.
        if not valid_responses and not llm_failures:
            llm = None
    return standard, llm, incomplete, len(parse_errors), llm_failures


def create_test_root(test_root):
    """Expose only php-app, with a link valid on both host and container paths."""
    if test_root.exists():
        shutil.rmtree(test_root)
    test_root.mkdir(parents=True)
    target = os.path.relpath(WEB_ROOT / 'php-app', start=test_root)
    (test_root / 'php-app').symlink_to(target, target_is_directory=True)


def verify_fuzzer_inputs(test_root, expected):
    script = ('import os,sys; root=sys.argv[1]; '
              'count=sum(os.path.isfile(os.path.join(entry.path,"index.php")) '
              'for project in os.scandir(root) if project.is_dir() '
              'for entry in os.scandir(project.path) if entry.is_dir()); '
              'print(count)')
    process = subprocess.run(compose('python', '-c', script, container_path(test_root)),
                             cwd=ROOT, capture_output=True, text=True)
    if process.returncode or process.stdout.strip() != str(expected):
        raise RuntimeError(f'容器中的 fuzzer 扫描目录应有 {expected} 个 PUT，'
                           f'实际为 {process.stdout.strip() or "不可读取"}；'
                           '已停止，未调用 LLM')


def run_project(project, index, args):
    record = {'project': project.name, 'status': 'running',
              'standard_count': None, 'llm_count': None}
    stage = ROOT / '.docker-state/batch-source' / f'{index:02d}-{project.name}'
    test_root = ROOT / '.docker-state/batch-test-root'
    try:
        if stage.exists():
            shutil.rmtree(stage)
        stage.parent.mkdir(parents=True, exist_ok=True)
        print(f'[{index}] 复制源码：{project.name}', flush=True)
        shutil.copytree(project, stage)
        before = set(PREPARATION.iterdir())
        code = run_command(compose('./prepare_step7.sh', '--app', container_path(stage),
                                   '--timeout', str(args.timeout)))
        run = find_preparation(before)
        manifest = json.loads((run / 'manifest.json').read_text(encoding='utf-8'))
        if code == 3 and manifest.get('status') == 'no_paths':
            record.update(status='no_paths', standard_count=0, llm_count=0)
            return record
        if code or manifest.get('status') != 'prepared':
            raise RuntimeError(f'准备流程失败，退出码 {code}；见 {run / "manifest.json"}')
        expected = manifest['put_count']
        if not isinstance(expected, int) or expected <= 0:
            raise RuntimeError('准备流程未生成 PUT')
        deployment = json.loads((run / 'deployment.json').read_text(encoding='utf-8'))
        if deployment.get('web_path') != container_path(WEB_ROOT / 'php-app'):
            raise RuntimeError('部署目标与预期的 Apache 目录不一致')
        create_test_root(test_root)
        verify_fuzzer_inputs(test_root, expected)
        result = FUZZ_RESULT
        previous_inode = result.stat().st_ino if result.exists() else None
        command = compose('python', 'llm-xss/PUT_fuzzer/PUT_fuzzer.py', '--test_path',
                          container_path(test_root), '--output', container_path(result),
                          '--timeout', str(args.fuzzer_timeout),
                          '--llm_workers', str(args.llm_workers))
        if not args.no_llm:
            command += ['--enable_llm', '--llm_provider', args.llm_provider,
                        '--llm_model', args.llm_model]
            if args.llm_api_base:
                command += ['--llm_api_base', args.llm_api_base]
        code = run_command(command)
        if code:
            raise RuntimeError(f'fuzzer 失败，退出码 {code}')
        if not result.is_file() or result.stat().st_ino == previous_inode:
            raise RuntimeError('fuzzer 未生成结果 JSON')
        standard, llm, incomplete, _, llm_failures = count_results(
            result, expected, llm_enabled=not args.no_llm)
        record.update(status='failed' if llm_failures else 'completed',
                      standard_count=standard, llm_count=llm)
        if not args.no_llm:
            record['llm_status'] = ('failed' if llm_failures else
                                    'skipped' if llm is None else 'completed')
        if llm_failures:
            record['error'] = f'LLM 阶段有 {llm_failures} 个 PUT 未完成有效测试；详见 {result}'
        if incomplete:
            record['incomplete_count'] = incomplete
        return record
    except (Exception, KeyboardInterrupt) as exc:
        record.update(status='interrupted' if isinstance(exc, KeyboardInterrupt) else 'failed',
                      error=str(exc))
        return record
    finally:
        if stage.exists():
            shutil.rmtree(stage)
        if test_root.exists():
            shutil.rmtree(test_root)


def main():
    parser = argparse.ArgumentParser(description='按目录顺序批量执行本地 XSS 手动实验（含 fuzzer）')
    parser.add_argument('source', type=source_path, help='D 盘项目父目录；可用 D:\\... 或 /mnt/d/...')
    parser.add_argument('--resume', type=Path, help='指定批次汇总 JSON，跳过已完成和无路径的项目')
    parser.add_argument('--list', action='store_true', help='只列出项目，不运行实验')
    parser.add_argument('--no-llm', action='store_true', help='只运行标准 fuzzer')
    parser.add_argument('--llm-provider', choices=sorted(SUPPORTED_PROVIDERS),
                        help='覆盖 .env 中的 XSS_LLM_PROVIDER；须同时指定 --llm-model')
    parser.add_argument('--llm-model', help='覆盖 .env 中的 XSS_LLM_MODEL，仅用于本次批量实验')
    parser.add_argument('--llm-api-base', help='覆盖 .env 中的 XSS_LLM_API_BASE')
    parser.add_argument('--llm-workers', type=int, default=4)
    parser.add_argument('--timeout', type=int, default=1800, help='准备阶段单个命令超时秒数')
    parser.add_argument('--fuzzer-timeout', type=int, default=120, help='每个 PUT 的标准测试超时秒数')
    args = parser.parse_args()
    args.llm_provider_explicit = args.llm_provider is not None
    args.llm_model_explicit = args.llm_model is not None
    args.llm_api_base_explicit = args.llm_api_base is not None
    if not args.source.is_dir():
        if os.environ.get('XSS_CONTAINER') == '1':
            parser.error(f'容器内无法访问项目父目录：{args.source}。请退出 ./init.sh 的容器终端，'
                         '在 Ubuntu-22.04 WSL 主机终端运行 batch_run.py')
        parser.error(f'找不到项目父目录：{args.source}')
    projects = sorted((p for p in args.source.iterdir() if p.is_dir() and not p.is_symlink()),
                      key=lambda p: (p.name.casefold(), p.name))
    if not projects:
        parser.error('父目录中没有项目文件夹')
    if args.list:
        for index, project in enumerate(projects, 1):
            print(f'{index:02d} {project.name}')
        return 0
    if args.timeout <= 0 or args.fuzzer_timeout <= 0 or args.llm_workers <= 0:
        parser.error('超时和并发数必须大于零')
    if not args.no_llm:
        if args.llm_provider_explicit != args.llm_model_explicit:
            parser.error('覆盖供应商时须同时指定 --llm-provider 和 --llm-model')
        settings = configured_llm_settings()
        args.llm_provider = args.llm_provider or settings['provider']
        args.llm_model = args.llm_model or settings['model']
        args.llm_api_base = args.llm_api_base if args.llm_api_base is not None else settings['api_base']
    RESULTS_ROOT.mkdir(parents=True, exist_ok=True)
    batch = args.resume
    if batch is None:
        batch = RESULTS_ROOT / datetime.now(ZoneInfo('Asia/Shanghai')).strftime('batch-%Y-%m-%d_%H-%M.json')
    elif not batch.is_file():
        migrated = RESULTS_ROOT / f'batch-{batch.name}.json'
        if batch.resolve().parent != RESULTS_ROOT / 'batch' or not migrated.is_file():
            parser.error(f'找不到续跑汇总文件：{batch}')
        batch = migrated
    lock_path = ROOT / '.docker-state/batch.lock'
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.error('已有批量实验在运行')
        current_config = {'source': str(args.source), 'projects': [p.name for p in projects],
                          'llm_enabled': not args.no_llm, 'llm_provider': args.llm_provider,
                          'llm_model': args.llm_model, 'llm_api_base': args.llm_api_base,
                          'timeout': args.timeout,
                          'fuzzer_timeout': args.fuzzer_timeout, 'llm_workers': args.llm_workers}
        report = {'config': current_config, 'results': []}
        if args.resume:
            report = json.loads(batch.read_text(encoding='utf-8'))
            if report.get('config') != current_config:
                parser.error('续跑参数或项目列表与原批次不同，或旧记录缺少配置')
        by_project = {row['project']: row for row in report['results']}
        previous_reports = [] if args.resume else [
            path for path in RESULTS_ROOT.glob('batch-*.json')
            if re.fullmatch(r'batch-(?:\d{4}-\d{2}-\d{2}_\d{2}-\d{2}|\d{8}-\d{6}-\d{6})\.json', path.name)
            and path != batch and path.is_file() and not path.is_symlink()
        ]
        if run_command(['docker', 'compose', 'up', '-d', '--no-build', '--wait',
                        '--wait-timeout', '180', 'lab']):
            raise RuntimeError('Docker 实验容器未就绪')
        if not args.no_llm:
            running = running_llm_settings()
            if ((not args.llm_provider_explicit and args.llm_provider != running['provider']) or
                (not args.llm_model_explicit and args.llm_model != running['model']) or
                (not args.llm_api_base_explicit and args.llm_api_base != running['api_base'])):
                raise RuntimeError('容器 LLM 配置与 .env 不一致；请执行 docker compose up -d --no-build --force-recreate lab')
        if not args.no_llm and args.llm_provider != 'local':
            key_names = [args.llm_provider.upper() + '_API_KEY']
            if args.llm_provider == 'ernie':
                key_names.append('ERNIE_SECRET_KEY')
            for key_name in key_names:
                if subprocess.run(compose('python', '-c',
                                          'import os,sys; sys.exit(0 if os.environ.get(sys.argv[1]) else 1)', key_name),
                                  cwd=ROOT, stdout=subprocess.DEVNULL).returncode:
                    raise RuntimeError(f'容器中缺少 {key_name}；请设置 .env 并重建容器')
        if args.no_llm:
            print('本批次只运行标准 fuzzer，不调用 LLM。', flush=True)
        else:
            print(f'本批次会调用 LLM：{args.llm_provider}/{args.llm_model}。', flush=True)
        PREPARATION.mkdir(parents=True, exist_ok=True)
        print(f'实验记录：{batch}', flush=True)
        for index, project in enumerate(projects, 1):
            if by_project.get(project.name, {}).get('status') in ('completed', 'no_paths'):
                continue
            print(f'\n[{index}/{len(projects)}] {project.name}', flush=True)
            row = run_project(project, index, args)
            by_project[project.name] = row
            report['results'] = list(by_project.values())
            atomic_json(batch, report)
            for previous in previous_reports:
                previous.unlink(missing_ok=True)
            previous_reports.clear()
            print(f'[{row["status"]}] {project.name} 标准 {row["standard_count"]}，'
                  f'LLM {row["llm_count"]} {row.get("error", "")}', flush=True)
            if row['status'] == 'interrupted':
                return 130
        return 0 if all(row['status'] in ('completed', 'no_paths') for row in by_project.values()) else 1


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, RuntimeError) as exc:
        print(f'批量实验停止：{exc}', file=sys.stderr)
        sys.exit(1)
