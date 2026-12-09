import os
import time
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime
import fcntl
import logging
from pathlib import Path
import re
import sys
import tempfile
import traceback
from zoneinfo import ZoneInfo

from tqdm import tqdm
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError
import threading

from models.verify_model import Sanitizer_Tester
from models.output_model import save_output, record_llm_result
from models.context_model import context, TimeoutException


LOG_DIRECTORY = Path(__file__).resolve().parent / 'output'
LOG_TIMEZONE = ZoneInfo('Asia/Shanghai')
LOG_NAME = re.compile(r'[0-9]{8}-[0-9]{4}\.log')


@contextmanager
def latest_log(directory):
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', buffering=1,
                                     dir=directory, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX)
                stamp = datetime.now(LOG_TIMEZONE).strftime('%Y%m%d-%H%M')
                path = directory / f'{stamp}.log'
                os.replace(temporary, path)
                for old in directory.iterdir():
                    if old != path and LOG_NAME.fullmatch(old.name) and old.is_file():
                        old.unlink()
            finally:
                os.close(lock)
            yield path, stream
        finally:
            temporary.unlink(missing_ok=True)


class DiagnosticFormatter(logging.Formatter):
    def format(self, record):
        time = datetime.fromtimestamp(record.created, LOG_TIMEZONE).strftime('%H:%M:%S')
        return f'{time} {record.levelname} {record.name} ({record.filename}:{record.lineno})'


def run_with_log(run, args):
    terminal = sys.stderr
    log_directory = Path(getattr(args, 'log_dir', LOG_DIRECTORY))
    try:
        with latest_log(log_directory) as (path, log), open(os.devnull, 'w') as sink:
            print(f'[准备] 日志 {path}', file=terminal, flush=True)
            print(f'开始时间 {datetime.now(LOG_TIMEZONE).isoformat(timespec="seconds")}', file=log)
            root = logging.getLogger()
            previous_handlers = root.handlers
            handler = logging.StreamHandler(log)
            handler.setLevel(logging.WARNING)
            handler.setFormatter(DiagnosticFormatter())
            root.handlers = [handler]
            try:
                with redirect_stdout(sink), redirect_stderr(sink):
                    run(args, terminal, log)
            except KeyboardInterrupt:
                print('运行已中断。', file=log)
                print('[中断]', file=terminal, flush=True)
                return 130
            except Exception as exc:
                print(f'运行失败（{type(exc).__name__}）', file=log)
                for frame in traceback.extract_tb(exc.__traceback__):
                    print(f'  {frame.filename}:{frame.lineno} {frame.name}', file=log)
                print('[失败] 详情见日志。', file=terminal, flush=True)
                return 1
            finally:
                root.handlers = previous_handlers
                handler.close()

            print('运行已完成。', file=log)
            print('[完成]', file=terminal, flush=True)
    except OSError as exc:
        print(f'无法保存运行日志（{exc.strerror}），目录 {log_directory}', file=terminal, flush=True)
        return 1
    return 0

# 创建logger实例
logger = logging.getLogger(__name__)

def parse_args():
    parser = argparse.ArgumentParser(description="PUT fuzzer with LLM enhancement")
    parser.add_argument('--test_path', type=str,
                        default=os.environ.get('XSS_WEB_ROOT', '/var/www/html/'),
                        help='PUT web directory; defaults to XSS_WEB_ROOT or /var/www/html/')
    parser.add_argument('--output', default=str(LOG_DIRECTORY / 'php-app.json'),
                       help='Current-run JSON output path; replaces the previous result')
    parser.add_argument('--log-dir', type=Path, default=LOG_DIRECTORY,
                        help='Directory for this run log; defaults to PUT_fuzzer/output')
    parser.add_argument('--enable_llm', action='store_true',
                       help='Enable LLM-enhanced testing')
    parser.add_argument('--llm_provider', type=str, default='qwen',
                       choices=['qwen', 'ernie', 'zhipu', 'deepseek', 'openai', 'claude', 'local'],
                       help='LLM provider to use')
    parser.add_argument('--llm_api_key', type=str,
                       help='API key for LLM service (or set via environment variable)')
    parser.add_argument('--llm_model', type=str,
                       help='LLM model name (optional, uses default if not specified)')
    parser.add_argument('--llm_api_base', type=str,
                       help='LLM API base URL (optional, overrides provider default endpoint, e.g. http://localhost:11434 for Ollama)')
    parser.add_argument('--timeout', type=int, default=120,
                       help='Timeout in seconds for each file test (default: 120)')
    parser.add_argument('--llm_workers', type=int, default=4,
                       help='Number of parallel workers for LLM testing (default: 4)')
    return parser.parse_args()

def process_file(test_put_path, context, results, results_lock, timeout=120):
    """
    处理单个文件的测试，带超时保护
    
    Args:
        test_put_path: 测试文件路径
        context: 上下文对象
        results: 结果字典（共享）
        results_lock: 线程锁
        timeout: 超时时间（秒）
    """
    # 创建本地results字典
    local_results = {
        "vulnerable_files": {},
        "safe_files": {},
        "cant_parse_files": []
    }
    
    try:
        local_results = context.test_put(test_put_path, local_results, timeout=timeout)
        
        # 使用锁保护共享的results字典
        with results_lock:
            results["vulnerable_files"].update(local_results.get("vulnerable_files", {}))
            results["safe_files"].update(local_results.get("safe_files", {}))
            results["cant_parse_files"].extend(local_results.get("cant_parse_files", []))
            
    except (TimeoutError, TimeoutException) as e:
        # 捕获两种超时异常
        logging.warning(f"[TIMEOUT] Test for {test_put_path} exceeded {timeout}s, skipping...")
        with results_lock:
            results["safe_files"][test_put_path] = {
                "test_count": 0,
                "error": f"timeout_{timeout}s"
            }
    except Exception as e:
        logging.error(f"[ERROR] Test for {test_put_path} failed: {e}")
        print(traceback.print_exc())
        with results_lock:
            results["safe_files"][test_put_path] = {
                "test_count": 0,
                "error": str(e)
            }

def run(args, terminal, run_log):
    results = {
        "vulnerable_files": {},
        "safe_files": {},
        "cant_parse_files": [],
        "testing_duration": 0
    }
    
    # 添加线程锁保护共享的results字典
    results_lock = threading.Lock()
    
    test_path = args.test_path
    result_file = args.output

    start_time = time.time()

    tester = Sanitizer_Tester()

    test_context = context(
        tester,
        enable_llm=args.enable_llm,
        llm_provider=args.llm_provider,
        llm_api_key=args.llm_api_key,
        llm_model=args.llm_model,
        llm_api_base=args.llm_api_base
    )
    
    print(f'LLM 启用 {args.enable_llm}，每文件超时 {args.timeout} 秒。', file=run_log)
    
    cms_list = [item for item in os.scandir(test_path) if item.is_dir()]
    thread_times = []
    try:
        with ThreadPoolExecutor(max_workers=8) as executor:
            tasks = []
            
            # 先统计文件数量以准确显示进度
            file_list = []
            for cms_entry in os.scandir(test_path):
                if not cms_entry.is_dir():
                    continue
                for path_entry in os.scandir(cms_entry.path):
                    if not path_entry.is_dir():
                        continue
                    test_put_path = os.path.join(path_entry.path, "index.php")
                    if os.path.isfile(test_put_path):
                        file_list.append(test_put_path)
            
            print(f'常规测试开始，共 {len(file_list)} 个文件。', file=run_log)
            
            # 提交所有测试任务
            for test_put_path in file_list:
                future = executor.submit(
                    process_file,
                    test_put_path,
                    test_context,
                    results,
                    results_lock,
                    args.timeout
                )
                tasks.append(future)
            
            # 等待所有任务完成
            for future in tqdm(as_completed(tasks), total=len(tasks), desc="Processing files",
                               file=terminal):
                try:
                    thread_start_time = time.time()
                    future.result(timeout=args.timeout+10)
                    thread_end_time = time.time()
                    thread_times.append(thread_end_time - thread_start_time)
                except TimeoutError:
                    logging.warning(f"[TIMEOUT] A file test exceeded the timeout limit")
                    thread_times.append(args.timeout)
                except Exception as e:
                    logging.error(f"[ERROR] Task failed: {e}")
                    traceback.print_exc()
    finally:
        end_time = time.time()
        total_runtime = end_time - start_time
        total_thread_time = sum(thread_times)
        
        # 阶段2: LLM批量测试所有safe文件（如果启用LLM）
        if args.enable_llm and results["safe_files"]:
            print(f"LLM 测试开始，共 {len(results['safe_files'])} 个文件，"
                  f"并行数 {args.llm_workers}。", file=run_log)
            
            llm_start_time = time.time()
            llm_tested = 0
            llm_found = 0
            
            # 对所有safe文件进行LLM并行测试
            safe_files_list = list(results["safe_files"].keys())
            
            def process_llm_file(test_put_path):
                """单个文件的LLM测试任务"""
                try:
                    llm_result = test_context._try_llm_after_timeout(test_put_path, timeout=60)
                    return test_put_path, llm_result, None
                except Exception as e:
                    return test_put_path, None, e
            
            with ThreadPoolExecutor(max_workers=args.llm_workers) as llm_executor:
                llm_futures = [
                    llm_executor.submit(process_llm_file, path)
                    for path in safe_files_list
                ]
                
                for future in tqdm(as_completed(llm_futures), total=len(llm_futures),
                                   desc="LLM testing safe files", file=terminal):
                    try:
                        test_put_path, llm_result, error = future.result(timeout=120)
                        
                        if error:
                            logger.error(f"[LLM] Error testing {test_put_path}: {error}")
                        with results_lock:
                            found = record_llm_result(
                                results, test_put_path, llm_result,
                                args.llm_provider, error=error,
                            )
                        if llm_result and llm_result.get("custom_payloads_tested", 0) > 0:
                            llm_tested += 1

                        if found:
                            llm_found += 1
                            logger.info(f"[LLM] ✅ Vulnerability found in {test_put_path}")
                        else:
                            logger.debug(f"[LLM] Result for {test_put_path}: "
                                         f"{results['safe_files'][test_put_path]['note']}")
                    
                    except TimeoutError:
                        logging.warning(f"[LLM] A file LLM test exceeded timeout")
                    except Exception as e:
                        logger.error(f"[LLM] Task failed: {e}")
            
            llm_end_time = time.time()
            llm_duration = llm_end_time - llm_start_time
            
            print(f'LLM 测试完成，已测试 {llm_tested} 个文件，确认 {llm_found} 项，'
                  f'耗时 {llm_duration:.2f} 秒。', file=run_log)
        
        # 重新计算总时间（包括LLM测试）
        final_end_time = time.time()
        final_total_runtime = final_end_time - start_time
        
        print(f'总耗时 {final_total_runtime:.4f} 秒，线程累计 {total_thread_time:.4f} 秒。',
              file=run_log)
        results["testing_duration"] = final_total_runtime
        save_output(results, result_file)


if __name__ == '__main__':
    raise SystemExit(run_with_log(run, parse_args()))
