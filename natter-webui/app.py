#!/usr/bin/env python3
"""
Natter Web Admin 主程序
带自动依赖检测功能
"""

import os
import sys
import logging
import sqlite3
import subprocess
import time
import json
import math
import secrets
import shlex
import socket
import threading
import codecs
from contextlib import contextmanager
from datetime import datetime
from functools import wraps
from logging.handlers import RotatingFileHandler

# 获取当前脚本所在的目录
basedir = os.path.abspath(os.path.dirname(__file__))

# 检查依赖是否安装
# 优先尝试从本地 lib 目录加载依赖
lib_path = os.path.join(os.path.dirname(__file__), 'lib')
if os.path.isdir(lib_path) and lib_path not in sys.path:
    sys.path.insert(0, lib_path)

import importlib.util

# 定义需要的依赖项
dependencies = ['flask', 'psutil', 'werkzeug', 'waitress']
missing_deps = []

# 检查每个依赖项是否可以被找到
for dep in dependencies:
    spec = importlib.util.find_spec(dep)
    if spec is None:
        missing_deps.append(dep)

# 如果有缺失的依赖项，则打印错误并退出
if missing_deps:
    print(f"错误：检测到缺失的依赖项: {', '.join(missing_deps)}")
    print("一个或多个必要的Python包未能加载。")
    print("请确保您已经通过 'pip install -r requirements.txt' 安装了所有依赖项。")
    print("如果您使用的是本地依赖包，请确保 'lib' 目录存在且包含所有必需的库。")
    sys.exit(1)

# 所有依赖都存在，现在可以安全地导入它们
from flask import Flask, g, jsonify, request, render_template, send_from_directory, session, redirect, url_for, flash
import psutil
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from waitress import serve

# 初始化应用
app = Flask(__name__)
try:
    _trusted_proxy_count = int(os.environ.get('NATTER_PROXY_COUNT', '0'))
except ValueError as error:
    raise RuntimeError('NATTER_PROXY_COUNT must be an integer from 0 to 5') from error
if not 0 <= _trusted_proxy_count <= 5:
    raise RuntimeError('NATTER_PROXY_COUNT must be an integer from 0 to 5')
if _trusted_proxy_count:
    app.wsgi_app = ProxyFix(
        app.wsgi_app,
        x_for=_trusted_proxy_count,
        x_proto=_trusted_proxy_count,
        x_host=_trusted_proxy_count,
    )
_configured_secret_key = os.environ.get('SECRET_KEY')
if _configured_secret_key and len(_configured_secret_key) < 32:
    raise RuntimeError('SECRET_KEY must contain at least 32 characters')
app.secret_key = _configured_secret_key or os.urandom(32)
data_dir = os.path.abspath(os.environ.get('NATTER_DATA_DIR') or basedir)
app.config['DATABASE'] = os.path.join(data_dir, 'natter.db')
app.config['LOG_DIR'] = os.path.join(data_dir, 'logs')
app.config['LIB_DIR'] = os.path.join(basedir, 'lib')
app.config.update(
    MAX_CONTENT_LENGTH=64 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('NATTER_HTTPS', '').lower() in ('1', 'true', 'yes'),
)

# 确保持久化数据和日志目录存在
os.makedirs(data_dir, exist_ok=True)
os.makedirs(app.config['LOG_DIR'], exist_ok=True)

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(),
        RotatingFileHandler(
            os.path.join(app.config['LOG_DIR'], 'web-admin.log'),
            maxBytes=2 * 1024 * 1024,
            backupCount=3,
            encoding='utf-8',
        )
    ]
)
logger = logging.getLogger('NatterWebAdmin')

# 打印关键路径信息
logger.info(f"当前工作目录: {os.getcwd()}")
logger.info(f"模板目录: {os.path.join(os.path.dirname(__file__), 'templates')}")

# --- 认证与授权 ---

# 防暴力破解机制
login_attempts = {}
ban_durations = [1, 5, 10, 30, 60] # 分钟
login_attempts_lock = threading.Lock()
MAX_PASSWORD_LENGTH = 1024
MAX_SETUP_TOKEN_LENGTH = 256
MAX_LOG_RESPONSE_BYTES = 512 * 1024
MAX_PROCESS_LOG_BYTES = 5 * 1024 * 1024
PROCESS_LOG_BACKUPS = 2
UNSAFE_METHODS = {'POST', 'PUT', 'PATCH', 'DELETE'}
_configured_setup_token = os.environ.get('NATTER_SETUP_TOKEN')
if _configured_setup_token and (
        not _configured_setup_token.isascii() or
        not 16 <= len(_configured_setup_token) <= MAX_SETUP_TOKEN_LENGTH):
    raise RuntimeError('NATTER_SETUP_TOKEN must contain 16 to 256 ASCII characters')
SETUP_TOKEN = _configured_setup_token or secrets.token_urlsafe(32)
_setup_token_announced = False
_setup_token_lock = threading.Lock()
_connection_locks = {}
_connection_locks_guard = threading.Lock()


def announce_setup_token():
    global _setup_token_announced
    with _setup_token_lock:
        if _setup_token_announced:
            return
        if _configured_setup_token:
            logger.info("首次初始化令牌已从 NATTER_SETUP_TOKEN 环境变量加载")
        else:
            logger.warning("首次初始化令牌（设置管理员后即失效）: %s", SETUP_TOKEN)
        _setup_token_announced = True


@contextmanager
def connection_lifecycle_lock(connection_id):
    with _connection_locks_guard:
        lock = _connection_locks.setdefault(connection_id, threading.Lock())
    with lock:
        yield


def csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


def csp_nonce():
    return getattr(g, 'csp_nonce', '')


app.jinja_env.globals['csrf_token'] = csrf_token
app.jinja_env.globals['csp_nonce'] = csp_nonce


@app.before_request
def enforce_csrf():
    g.csp_nonce = secrets.token_urlsafe(16)
    if request.method not in UNSAFE_METHODS:
        return None
    # Let protected API routes produce a consistent JSON 401 for anonymous clients.
    if request.path.startswith('/api/') and not session.get('logged_in'):
        return None

    expected = session.get('_csrf_token')
    supplied = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token')
    if expected and supplied and secrets.compare_digest(expected, supplied):
        return None

    if request.path.startswith('/api/') or request.is_json or request.path == '/login':
        return jsonify({'error': 'CSRF token missing or invalid'}), 403

    flash('页面已过期，请重试。', 'danger')
    return redirect(request.referrer or url_for('login'))


@app.after_request
def add_security_headers(response):
    nonce = getattr(g, 'csp_nonce', '')
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        f"script-src 'self' 'nonce-{nonce}'; "
        "style-src 'self' 'unsafe-inline'; font-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'same-origin'
    response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    if (request.path.startswith('/api/') or session.get('logged_in') or
            request.path in ('/login', '/register')):
        response.headers['Cache-Control'] = 'no-store'
    if request.is_secure:
        response.headers['Strict-Transport-Security'] = 'max-age=31536000'
    return response


@app.errorhandler(413)
def request_too_large(_error):
    if request.path.startswith('/api/') or request.path == '/login' or request.is_json:
        return jsonify({'error': '请求体不能超过 64 KiB'}), 413
    if request.path == '/register':
        flash('请求体不能超过 64 KiB', 'danger')
        return render_template('register.html'), 413
    return 'Request body too large', 413

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('logged_in'):
            if request.path.startswith('/api/'):
                return jsonify({'error': 'Authentication required'}), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# --- 数据库与核心功能 ---


@contextmanager
def database_connection(row_factory=None):
    """Yield a transactional SQLite connection and always close it."""
    conn = sqlite3.connect(app.config['DATABASE'])
    if row_factory is not None:
        conn.row_factory = row_factory
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

# 初始化数据库
def init_db():
    database_dir = os.path.dirname(app.config['DATABASE'])
    if database_dir:
        os.makedirs(database_dir, exist_ok=True)
    os.makedirs(app.config['LOG_DIR'], exist_ok=True)
    with database_connection() as conn:
        c = conn.cursor()
        c.execute('''
            CREATE TABLE IF NOT EXISTS connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                command TEXT NOT NULL,
                is_auto_detected BOOLEAN DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                pid INTEGER
            )
        ''')

        c.execute("PRAGMA table_info(connections)")
        columns = [row[1] for row in c.fetchall()]

        if 'autostart' not in columns:
            c.execute("ALTER TABLE connections ADD COLUMN autostart BOOLEAN DEFAULT 0")
        if 'params' not in columns:
            c.execute("ALTER TABLE connections ADD COLUMN params TEXT")
        if 'process_create_time' not in columns:
            c.execute("ALTER TABLE connections ADD COLUMN process_create_time REAL")

        c.execute('''
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        ''')
    logger.info("数据库初始化或更新完成")

def python_script_argument(cmdline):
    index = 1
    while index < len(cmdline):
        argument = cmdline[index].strip("\"'")
        if argument == '--':
            index += 1
            break
        if not argument.startswith('-'):
            break
        if argument in ('-c', '-m'):
            return None
        if argument in ('-W', '-X', '--check-hash-based-pycs'):
            index += 2
        else:
            index += 1
    return cmdline[index].strip("\"'") if index < len(cmdline) else None


# 仅把实际脚本参数为 natter.py 的 Python 进程视作可管理进程。
def is_natter_process(process, expected_create_time=None):
    try:
        if 'python' not in process.name().lower():
            return False
        script_path = python_script_argument(process.cmdline())
        if not script_path or os.path.basename(script_path).lower() != 'natter.py':
            return False
        if expected_create_time is not None:
            canonical_script = os.path.normcase(os.path.abspath(os.path.join(basedir, 'natter.py')))
            if os.path.normcase(os.path.abspath(script_path)) != canonical_script:
                return False
            return abs(process.create_time() - float(expected_create_time)) <= 0.01
        return True
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, ValueError, TypeError):
        return False


def get_natter_process(pid, expected_create_time):
    if expected_create_time is None:
        return None
    try:
        process = psutil.Process(pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError, TypeError):
        return None
    return process if is_natter_process(process, expected_create_time) else None


# 检测运行中的Natter进程 - 最终修复版
def detect_natter_processes():
    natter_processes = []
    try:
        for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'create_time']):
            try:
                cmdline = proc.info.get('cmdline')
                
                if cmdline and is_natter_process(proc):
                    natter_processes.append({
                        'pid': proc.info['pid'],
                        'cmdline': ' '.join(cmdline),
                        'create_time': proc.info['create_time'],
                        'status': 'running'
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
    except Exception as e:
        logger.error(f"进程检测失败: {str(e)}")
    return natter_processes

# 获取所有连接（包括自动检测的）- 重构版
def get_all_connections():
    db_connections = []
    try:
        with database_connection(sqlite3.Row) as conn:
            c = conn.cursor()
            c.execute("SELECT * FROM connections")
            db_connections = [dict(row) for row in c.fetchall()]
    except Exception as e:
        logger.error(f"数据库查询失败: {str(e)}")
    
    running_processes = {p['pid']: p for p in detect_natter_processes()}
    
    final_connections = []
    db_pids_to_clear = []

    for conn_dict in db_connections:
        pid = conn_dict.get('pid')
        if pid:
            running = running_processes.get(pid)
            expected_create_time = conn_dict.get('process_create_time')
            create_time_matches = (
                running and expected_create_time is not None and
                abs(running['create_time'] - expected_create_time) <= 0.01
            )
            if create_time_matches:
                conn_dict['status'] = 'running'
                running_processes.pop(pid)
            else:
                conn_dict['status'] = 'stopped'
                db_pids_to_clear.append(conn_dict['id'])
                conn_dict['pid'] = None
                conn_dict['process_create_time'] = None
        else:
            conn_dict['status'] = 'stopped'
        
        final_connections.append(conn_dict)

    if db_pids_to_clear:
        try:
            with database_connection() as conn:
                c = conn.cursor()
                c.execute(
                    "UPDATE connections SET pid = NULL, process_create_time = NULL "
                    "WHERE id IN ({})".format(','.join('?' for _ in db_pids_to_clear)),
                    db_pids_to_clear
                )
                logger.info(f"已清理无效的PID，涉及的连接ID: {db_pids_to_clear}")
        except Exception as e:
            logger.error(f"清理无效PID失败: {str(e)}")

    for pid, proc_info in running_processes.items():
        final_connections.append({
            'id': None,
            'name': f"手动进程 ({proc_info['pid']})",
            'command': proc_info['cmdline'],
            'is_auto_detected': True,
            'created_at': datetime.fromtimestamp(proc_info['create_time']).isoformat(),
            'pid': proc_info['pid'],
            'process_create_time': proc_info['create_time'],
            'status': 'running',
            'autostart': False,
            'params': None
        })
        
    return final_connections

def parse_command(command):
    if not isinstance(command, str) or not command.strip():
        raise ValueError("命令不能为空")
    try:
        parts = shlex.split(command, posix=os.name != 'nt')
    except ValueError as exc:
        raise ValueError("命令中的引号不匹配") from exc
    if os.name == 'nt':
        parts = [part[1:-1] if len(part) >= 2 and part[0] == part[-1] == '"' else part
                 for part in parts]
    if not parts:
        raise ValueError("命令不能为空")
    return parts


def direct_natter_argv(command):
    parts = parse_command(command)
    executable_name = os.path.basename(parts[0]).lower()
    executable_stem = executable_name[:-4] if executable_name.endswith('.exe') else executable_name
    python_suffix = executable_stem[len('python'):] if executable_stem.startswith('python') else None
    is_python = python_suffix is not None and (
        python_suffix == '' or python_suffix.replace('.', '').isdigit()
    )

    if is_python and len(parts) >= 2 and os.path.basename(parts[1]).lower() == 'natter.py':
        natter_args = parts[2:]
    elif executable_name == 'natter.py':
        natter_args = parts[1:]
    else:
        raise ValueError("命令模式只允许启动 natter.py")

    return [sys.executable, os.path.join(basedir, 'natter.py'), *natter_args]


NATTER_BOOLEAN_PARAMS = {'v', 'q', 'u', 'U', 'r'}
NATTER_PARAM_FLAGS = (
    ('v', '-v'), ('q', '-q'), ('u', '-u'), ('U', '-U'),
    ('k', '-k'), ('s', '-s'), ('h', '-h'), ('e', '-e'),
    ('i', '-i'), ('b', '-b'), ('m', '-m'), ('t', '-t'),
    ('p', '-p'), ('r', '-r'),
)
NATTER_FORWARD_METHODS = {
    'none', 'test',
    'iptables', 'sudo-iptables', 'iptables-snat', 'sudo-iptables-snat',
    'nftables', 'sudo-nftables', 'nftables-snat', 'sudo-nftables-snat',
    'socat', 'gost', 'socket',
}


def build_command_argv_from_params(params):
    params_error = validate_params(params)
    if params_error:
        raise ValueError(params_error)

    command_parts = [sys.executable, os.path.join(basedir, 'natter.py')]
    for key, arg in NATTER_PARAM_FLAGS:
        value = params.get(key)
        if key in NATTER_BOOLEAN_PARAMS:
            if value:
                command_parts.append(arg)
            continue
        if value is None or value == '':
            continue
        if key == 's':
            servers = [value] if isinstance(value, str) else value
            for server in servers:
                command_parts.extend((arg, server))
            continue
        command_parts.extend((arg, str(value)))
    return command_parts


def command_argv_for_connection(connection):
    if connection.get('params') is not None:
        try:
            params = json.loads(connection['params'])
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("参数配置已损坏") from exc
        if not isinstance(params, dict):
            raise ValueError("参数配置格式无效")
        return build_command_argv_from_params(params)
    return direct_natter_argv(connection.get('command'))


def find_started_natter_process(parent_process, timeout=2.0):
    deadline = time.monotonic() + timeout
    observed_process = None
    observed_since = None
    while time.monotonic() < deadline:
        found_natter = False
        try:
            parent = psutil.Process(parent_process.pid)
            candidates = [parent] + parent.children(recursive=True)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            candidates = []
        for candidate in candidates:
            if is_natter_process(candidate):
                try:
                    identity = (candidate.pid, candidate.create_time())
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                found_natter = True
                if identity != observed_process:
                    observed_process = identity
                    observed_since = time.monotonic()
                elif time.monotonic() - observed_since >= 0.5:
                    return candidate
                break
        if not found_natter:
            observed_process = None
            observed_since = None
        if parent_process.poll() is not None and not found_natter:
            break
        time.sleep(0.1)
    return None


def connection_log_paths(connection_id):
    base_path = os.path.join(app.config['LOG_DIR'], f"natter_{connection_id}.log")
    return [base_path, *(f"{base_path}.{index}" for index in range(1, PROCESS_LOG_BACKUPS + 1))]


def remove_connection_logs(connection_id):
    for log_path in connection_log_paths(connection_id):
        try:
            os.remove(log_path)
        except FileNotFoundError:
            continue
        except OSError as error:
            logger.warning("删除连接 %s 的日志 %s 失败: %s", connection_id, log_path, error)


def stream_process_output(output_pipe, log_file):
    handler = RotatingFileHandler(
        log_file,
        maxBytes=MAX_PROCESS_LOG_BYTES,
        backupCount=PROCESS_LOG_BACKUPS,
        encoding='utf-8',
    )
    handler.setFormatter(logging.Formatter('%(message)s'))
    decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
    read_available = getattr(output_pipe, 'read1', output_pipe.read)
    try:
        while True:
            chunk = read_available(8192)
            if not chunk:
                remainder = decoder.decode(b'', final=True)
                if remainder:
                    handler.emit(logging.LogRecord(
                        'NatterProcess', logging.INFO, '', 0, remainder, (), None
                    ))
                break
            message = decoder.decode(chunk)
            if message:
                handler.emit(logging.LogRecord(
                    'NatterProcess', logging.INFO, '', 0, message.rstrip('\r\n'), (), None
                ))
    except Exception as error:
        logger.error("写入 Natter 进程日志失败: %s", error)
    finally:
        output_pipe.close()
        handler.close()


def start_process_log_writer(output_pipe, log_file):
    writer = threading.Thread(
        target=stream_process_output,
        args=(output_pipe, log_file),
        name=f"natter-log-{os.path.basename(log_file)}",
        daemon=True,
    )
    writer.start()
    return writer


# 启动Natter连接
def start_connection(conn_id):
    with connection_lifecycle_lock(conn_id):
        return _start_connection_unlocked(conn_id)


def _start_connection_unlocked(conn_id):
    try:
        with database_connection(sqlite3.Row) as conn_db:
            c = conn_db.cursor()
            c.execute("SELECT * FROM connections WHERE id = ?", (conn_id,))
            row = c.fetchone()
            if not row:
                return False, "连接不存在"
            connection = dict(row)

            if connection['pid'] and get_natter_process(
                    connection['pid'], connection.get('process_create_time')):
                return False, "连接已在运行中"
            if connection['pid']:
                c.execute(
                    "UPDATE connections SET pid = NULL, process_create_time = NULL WHERE id = ?",
                    (conn_id,)
                )

            argv = command_argv_for_connection(connection)
            log_file = connection_log_paths(conn_id)[0]
            logger.info("准备启动 Natter 连接 ID: %s", conn_id)

            proc_env = os.environ.copy()
            proc_env['PYTHONIOENCODING'] = 'utf-8'
            proc_env.pop('SECRET_KEY', None)
            proc_env.pop('NATTER_SETUP_TOKEN', None)
            remove_connection_logs(conn_id)
            parent_process = subprocess.Popen(
                argv,
                shell=False,
                cwd=basedir,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=proc_env,
            )
            if parent_process.stdout is None:
                raise OSError("无法捕获 Natter 进程日志")
            log_writer = start_process_log_writer(parent_process.stdout, log_file)

            natter_process = find_started_natter_process(parent_process)
            if natter_process is not None:
                process_create_time = natter_process.create_time()
                c.execute(
                    "UPDATE connections SET pid = ?, process_create_time = ? WHERE id = ?",
                    (natter_process.pid, process_create_time, conn_id)
                )
                logger.info("成功识别到 Natter 进程，PID: %s", natter_process.pid)
                return True, "启动成功"

            logger.error("启动连接 %s 后未找到预期的 Natter 进程。", conn_id)
            if parent_process.poll() is None:
                parent_process.terminate()
                try:
                    parent_process.wait(timeout=2)
                except (subprocess.TimeoutExpired, AttributeError):
                    pass
            log_writer.join(timeout=1)

            log_content = ""
            try:
                with open(log_file, 'r', encoding='utf-8') as f:
                    log_content = "".join(f.readlines()[-10:])
            except OSError as log_error:
                log_content = f"无法读取日志文件: {log_error}"
            return False, f"启动失败：未找到Natter进程。请检查命令和日志。\n\n日志尾部信息:\n{log_content}"
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        logger.error("启动连接过程中出错: %s", e)
        return False, f"启动失败: {e}"
    except Exception as e:
        logger.exception("启动连接过程中发生内部错误: %s", e)
        return False, "启动失败: 内部错误"

# 停止Natter连接
def stop_connection(conn_id):
    with connection_lifecycle_lock(conn_id):
        return _stop_connection_unlocked(conn_id)


def _stop_connection_unlocked(conn_id):
    try:
        with database_connection() as conn_db:
            c = conn_db.cursor()
            c.execute(
                "SELECT pid, process_create_time FROM connections WHERE id = ?",
                (conn_id,)
            )
            result = c.fetchone()
            
            if result is None:
                return False, "连接不存在"
            if not result[0]:
                return False, "连接未运行"
            
            pid, expected_create_time = result
            
            try:
                process = get_natter_process(pid, expected_create_time)
                if process is None:
                    c.execute(
                        "UPDATE connections SET pid = NULL, process_create_time = NULL WHERE id = ?",
                        (conn_id,)
                    )
                    return False, "进程身份不匹配，已清理失效记录"
                process.terminate()
                process.wait(timeout=10)
                
                c.execute(
                    "UPDATE connections SET pid = NULL, process_create_time = NULL WHERE id = ?",
                    (conn_id,)
                )
                
                return True, "停止成功"
            except psutil.NoSuchProcess:
                c.execute(
                    "UPDATE connections SET pid = NULL, process_create_time = NULL WHERE id = ?",
                    (conn_id,)
                )
                return False, "进程不存在"
            except Exception as e:
                logger.error("停止连接 %s 的进程失败: %s", conn_id, e)
                return False, "停止失败: 无法终止进程"
    except Exception as e:
        logger.error(f"停止连接过程中出错: {str(e)}")
        return False, "停止失败: 内部错误"

# 自动启动连接
def autostart_connections():
    logger.info("检查自动启动连接...")
    try:
        with database_connection(sqlite3.Row) as conn:
            c = conn.cursor()
            c.execute("SELECT id FROM connections WHERE autostart = 1")
            connections_to_start = c.fetchall()
            
            if connections_to_start:
                logger.info(f"发现 {len(connections_to_start)} 个需要自动启动的连接。")
                for row in connections_to_start:
                    conn_id = row['id']
                    logger.info(f"正在自动启动连接 ID: {conn_id}")
                    success, message = start_connection(conn_id)
                    if not success:
                        logger.error(f"自动启动连接 ID: {conn_id} 失败: {message}")
            else:
                logger.info("没有需要自动启动的连接。")
    except Exception as e:
        logger.error(f"自动启动连接时出错: {str(e)}")

# 从参数构建用于显示和持久化的命令；执行时始终重新构建 argv。
def build_command_from_params(params):
    argv = build_command_argv_from_params(params)
    return subprocess.list2cmdline(argv) if os.name == 'nt' else shlex.join(argv)


def json_object_from_request():
    if not request.is_json:
        return None, (jsonify({'error': 'Content-Type 必须为 application/json'}), 415)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, (jsonify({'error': '请求体必须是 JSON 对象'}), 400)
    return data, None


def validate_params(params):
    if not isinstance(params, dict):
        return "params 必须是 JSON 对象"

    allowed = {key for key, _ in NATTER_PARAM_FLAGS} | {'target_os'}
    unknown = set(params) - allowed
    if unknown:
        return f"不支持的参数: {', '.join(sorted(map(str, unknown)))}"

    for key in NATTER_BOOLEAN_PARAMS:
        if key in params and not isinstance(params[key], bool):
            return f"参数 {key} 必须是布尔值"

    for key in ('h', 'e', 'i', 'm', 't', 'target_os'):
        value = params.get(key)
        if value not in (None, '') and not isinstance(value, str):
            return f"参数 {key} 必须是字符串"

    if params.get('target_os') not in (None, '', 'linux', 'windows'):
        return "目标操作系统无效"

    for key, label, minimum, maximum in (
            ('b', '绑定端口', 0, 65535),
            ('p', '转发端口', 0, 65535),
            ('k', '保活间隔', 1, None)):
        value = params.get(key)
        if value in (None, ''):
            continue
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            return f"{label}必须是整数"
        try:
            parsed_value = int(value)
        except (TypeError, ValueError):
            return f"{label}必须是整数"
        if parsed_value < minimum or (maximum is not None and parsed_value > maximum):
            if maximum is None:
                return f"{label}必须是正整数"
            return f"{label}必须在 {minimum} 到 {maximum} 之间"

    stun_servers = params.get('s')
    if stun_servers not in (None, ''):
        if isinstance(stun_servers, str):
            stun_servers = [stun_servers]
        elif not isinstance(stun_servers, list):
            return "参数 s 必须是字符串或字符串列表"
        for server in stun_servers:
            if not isinstance(server, str) or not server:
                return "参数 s 中的服务器地址必须是非空字符串"
            address_parts = server.split(':', 1)
            if len(address_parts) == 2:
                port_text = address_parts[1]
                try:
                    valid_port = port_text.isdigit() and 0 <= int(port_text) <= 65535
                except ValueError:
                    valid_port = False
                if not valid_port:
                    return f"STUN 服务器端口无效: {server}"

    keepalive_server = params.get('h')
    if keepalive_server not in (None, ''):
        address_parts = keepalive_server.split(':', 1)
        if len(address_parts) == 2:
            port_text = address_parts[1]
            try:
                valid_port = port_text.isdigit() and 0 <= int(port_text) <= 65535
            except ValueError:
                valid_port = False
            if not valid_port:
                return f"保活服务器端口无效: {keepalive_server}"

    notify_path = params.get('e')
    if notify_path not in (None, ''):
        resolved_path = notify_path if os.path.isabs(notify_path) else os.path.join(basedir, notify_path)
        if not os.path.isfile(resolved_path):
            return f"通知脚本不存在: {notify_path}"

    target_ip = params.get('t')
    if target_ip not in (None, ''):
        try:
            socket.inet_aton(target_ip)
        except (OSError, TypeError):
            return f"转发目标必须是 IPv4 地址: {target_ip}"

    method = params.get('m')
    if method not in (None, '') and method not in NATTER_FORWARD_METHODS:
        return f"不支持的转发方式: {method}"
    return None


def validate_connection_payload(data):
    name = data.get('name')
    if not isinstance(name, str) or not name.strip():
        return None, "缺少必要参数 (名称)"
    name = name.strip()
    if len(name) > 200:
        return None, "名称不能超过 200 个字符"

    autostart = data.get('autostart', False)
    if not isinstance(autostart, bool):
        return None, "autostart 必须是布尔值"

    params = data.get('params')
    command = data.get('command')
    if params is not None:
        if not isinstance(params, dict):
            return None, "params 必须是 JSON 对象或 null"
        params_error = validate_params(params)
        if params_error:
            return None, params_error
        command = build_command_from_params(params)
    else:
        if not isinstance(command, str) or not command.strip():
            return None, "缺少必要参数 (命令)"
        if len(command) > 4096:
            return None, "命令不能超过 4096 个字符"
        try:
            direct_natter_argv(command)
        except ValueError as exc:
            return None, str(exc)
        command = command.strip()

    return {
        'name': name,
        'command': command,
        'params': params,
        'autostart': autostart,
    }, None


def validate_password(password):
    if not isinstance(password, str) or not password:
        return "密码不能为空"
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"密码不能超过 {MAX_PASSWORD_LENGTH} 个字符"
    return None


def read_log_tail(log_file, max_bytes=MAX_LOG_RESPONSE_BYTES):
    with open(log_file, 'rb') as log_handle:
        log_handle.seek(0, os.SEEK_END)
        size = log_handle.tell()
        truncated = size > max_bytes
        log_handle.seek(max(0, size - max_bytes), os.SEEK_SET)
        content = log_handle.read(max_bytes).decode('utf-8', errors='replace')

    if truncated:
        first_newline = content.find('\n')
        if first_newline >= 0:
            content = content[first_newline + 1:]
        content = f"[日志过长，仅显示最后 {max_bytes // 1024} KiB]\n{content}"
    return content

# API路由
@app.route('/api/health', methods=['GET'])
def health_api():
    try:
        if not os.path.isfile(app.config['DATABASE']):
            raise sqlite3.DatabaseError('database does not exist')
        with database_connection() as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN (?, ?)",
                ('connections', 'settings'),
            ).fetchall()
        if {row[0] for row in rows} != {'connections', 'settings'}:
            raise sqlite3.DatabaseError('required tables are missing')
        return jsonify({'status': 'ok'})
    except (OSError, sqlite3.Error) as error:
        logger.error("健康检查失败: %s", error)
        return jsonify({'status': 'error'}), 503


@app.route('/api/connections', methods=['GET'])
@login_required
def get_connections_api():
    connections = get_all_connections()
    return jsonify(connections)

@app.route('/api/connections', methods=['POST'])
@login_required
def create_connection_api():
    try:
        data, error_response = json_object_from_request()
        if error_response:
            return error_response
        connection, validation_error = validate_connection_payload(data)
        if validation_error:
            return jsonify({'error': validation_error}), 400

        with database_connection() as conn:
            c = conn.cursor()
            c.execute(
                "INSERT INTO connections (name, command, autostart, params) VALUES (?, ?, ?, ?)",
                (
                    connection['name'],
                    connection['command'],
                    connection['autostart'],
                    json.dumps(connection['params'], ensure_ascii=False)
                    if connection['params'] is not None else None,
                )
            )
            conn_id = c.lastrowid
            return jsonify({"id": conn_id, "message": "连接创建成功"}), 201
    except Exception as e:
        logger.error(f"创建连接失败: {str(e)}")
        return jsonify({"error": "创建连接时发生内部错误"}), 500

@app.route('/api/connections/<int:conn_id>', methods=['PUT'])
@login_required
def update_connection_api(conn_id):
    try:
        data, error_response = json_object_from_request()
        if error_response:
            return error_response
        connection, validation_error = validate_connection_payload(data)
        if validation_error:
            return jsonify({'error': validation_error}), 400

        with database_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT id FROM connections WHERE id = ?", (conn_id,))
            if not c.fetchone():
                return jsonify({"error": "连接不存在"}), 404
            
            c.execute(
                "UPDATE connections SET name = ?, command = ?, autostart = ?, params = ? WHERE id = ?",
                (
                    connection['name'],
                    connection['command'],
                    connection['autostart'],
                    json.dumps(connection['params'], ensure_ascii=False)
                    if connection['params'] is not None else None,
                    conn_id,
                )
            )
        
        return jsonify({"success": True, "message": "连接更新成功"})
    except Exception as e:
        logger.error(f"更新连接 {conn_id} 失败: {str(e)}")
        return jsonify({"error": "更新连接时发生内部错误"}), 500

@app.route('/api/connections/<int:conn_id>/start', methods=['POST'])
@login_required
def start_connection_api(conn_id):
    success, message = start_connection(conn_id)
    status = 200 if success else (404 if message == "连接不存在" else 400)
    return jsonify({"success": success, "message": message}), status

@app.route('/api/connections/<int:conn_id>/stop', methods=['POST'])
@login_required
def stop_connection_api(conn_id):
    success, message = stop_connection(conn_id)
    status = 200 if success else (404 if message in ("连接不存在", "进程不存在") else 409)
    return jsonify({"success": success, "message": message}), status

@app.route('/api/processes/<int:pid>/stop', methods=['POST'])
@login_required
def stop_manual_process(pid):
    try:
        logger.info(f"尝试停止手动进程，PID: {pid}")
        data = request.get_json(silent=True) if request.data else {}
        if data is None:
            data = {}
        if not isinstance(data, dict):
            return jsonify({"success": False, "message": "请求体必须是 JSON 对象"}), 400
        expected_create_time = data.get('create_time')
        if (isinstance(expected_create_time, bool) or
                not isinstance(expected_create_time, (int, float)) or
                not math.isfinite(expected_create_time) or expected_create_time <= 0):
            return jsonify({"success": False, "message": "缺少有效的进程创建时间"}), 400
        process = psutil.Process(pid)
        if not is_natter_process(process, expected_create_time):
            logger.warning("拒绝停止身份不匹配的进程 %s", pid)
            return jsonify({"success": False, "message": "目标不是匹配的 Natter 进程"}), 409
        process.terminate()
        process.wait(timeout=10)
        logger.info(f"进程 {pid} 已成功终止。")
        return jsonify({"success": True, "message": f"进程 {pid} 已成功停止"})
    except psutil.NoSuchProcess:
        logger.warning(f"进程 {pid} 不存在。")
        return jsonify({"success": False, "message": "进程不存在"}), 404
    except psutil.AccessDenied:
        logger.error(f"尝试停止进程 {pid} 时权限不足。")
        return jsonify({"success": False, "message": "权限不足，无法停止进程"}), 403
    except Exception as e:
        logger.error(f"停止进程 {pid} 失败: {str(e)}")
        return jsonify({"success": False, "message": "停止进程时发生内部错误"}), 500

@app.route('/api/connections/<int:conn_id>', methods=['DELETE'])
@login_required
def delete_connection(conn_id):
    with connection_lifecycle_lock(conn_id):
        return _delete_connection_unlocked(conn_id)


def _delete_connection_unlocked(conn_id):
    try:
        with database_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT pid, process_create_time FROM connections WHERE id = ?", (conn_id,))
            result = c.fetchone()
            if result is None:
                return jsonify({"error": "连接不存在"}), 404
            if result and result[0]:
                try:
                    process = get_natter_process(result[0], result[1])
                    if process is not None:
                        process.terminate()
                        try:
                            process.wait(timeout=10)
                        except psutil.TimeoutExpired:
                            return jsonify({"error": "进程未能及时停止，连接未删除"}), 409
                    else:
                        logger.warning("删除连接 %s 时未终止身份不匹配的 PID %s", conn_id, result[0])
                except psutil.NoSuchProcess:
                    pass
            
            c.execute("DELETE FROM connections WHERE id = ?", (conn_id,))
            remove_connection_logs(conn_id)
                
            return jsonify({"success": True}), 200
    except Exception as e:
        logger.error("删除连接 %s 失败: %s", conn_id, e)
        return jsonify({"error": "删除连接时发生内部错误"}), 500

@app.route('/api/connections/<int:conn_id>/log', methods=['GET'])
@login_required
def get_connection_log(conn_id):
    log_file = os.path.join(app.config['LOG_DIR'], f"natter_{conn_id}.log")
    if not os.path.exists(log_file):
        return jsonify({"error": "日志文件不存在"}), 404
    
    try:
        content = read_log_tail(log_file)
        return jsonify({"log": content})
    except Exception as e:
        logger.error("读取连接 %s 日志失败: %s", conn_id, e)
        return jsonify({"error": "读取日志时发生内部错误"}), 500

@app.route('/api/port/<int:port>/processes', methods=['GET'])
@login_required
def get_processes_by_port_api(port):
    """获取指定端口上监听的进程列表"""
    if not 1 <= port <= 65535:
        return jsonify({"error": "端口必须在 1 到 65535 之间"}), 400
    protocol = request.args.get('protocol', 'tcp').lower()
    if protocol not in ('tcp', 'udp'):
        return jsonify({"error": "protocol 必须是 tcp 或 udp"}), 400
    processes = []
    try:
        for conn in psutil.net_connections(kind=protocol):
            is_matching_socket = (
                conn.laddr and conn.laddr.port == port and
                (protocol == 'udp' or conn.status == 'LISTEN')
            )
            if is_matching_socket:
                if conn.pid is None:
                    continue
                try:
                    p = psutil.Process(conn.pid)
                    processes.append({
                        'pid': p.pid,
                        'name': p.name(),
                        'username': p.username(),
                        'create_time': datetime.fromtimestamp(p.create_time()).isoformat()
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    # 如果进程在查询时已经不存在或无权访问，则跳过
                    continue
        logger.info("成功查询 %s 端口 %s 的占用情况，找到 %s 个进程。",
                    protocol.upper(), port, len(processes))
        return jsonify(processes)
    except Exception as e:
        logger.error(f"获取端口 {port} 的进程列表时出错: {str(e)}")
        return jsonify({"error": "获取进程列表时发生内部错误"}), 500


@app.route('/api/change-password', methods=['POST'])
@login_required
def change_password():
    data, error_response = json_object_from_request()
    if error_response:
        return error_response
    old_password = data.get('old_password')
    new_password = data.get('new_password')

    password_error = validate_password(old_password) or validate_password(new_password)
    if password_error:
        return jsonify({"success": False, "message": password_error}), 400

    try:
        with database_connection() as conn:
            c = conn.cursor()
            c.execute("SELECT value FROM settings WHERE key = 'password_hash'")
            password_hash_row = c.fetchone()

            if password_hash_row and check_password_hash(password_hash_row[0], old_password):
                new_password_hash = generate_password_hash(new_password)
                c.execute("UPDATE settings SET value = ? WHERE key = 'password_hash'", (new_password_hash,))
                session.clear()
                logger.info(f"用户 {request.remote_addr} 成功修改密码")
                return jsonify({"success": True, "message": "密码修改成功，请重新登录。"})
            else:
                logger.warning(f"用户 {request.remote_addr} 尝试修改密码失败：旧密码错误")
                return jsonify({"success": False, "message": "旧密码错误"}), 401
    except Exception as e:
        logger.error(f"修改密码时发生内部错误: {e}")
        return jsonify({"success": False, "message": "修改密码时发生内部错误"}), 500


# --- 认证路由 ---


def remaining_ban_seconds(ip):
    now = time.time()
    with login_attempts_lock:
        state = login_attempts.get(ip)
        if not state or state['ban_until'] <= now:
            return 0
        return max(1, math.ceil(state['ban_until'] - now))


def record_login_failure(ip):
    now = time.time()
    with login_attempts_lock:
        state = login_attempts.setdefault(
            ip, {'count': 0, 'ban_until': 0, 'ban_level': 0}
        )
        state['count'] += 1
        if state['count'] < 5:
            return state['count'], 0

        level = min(state['ban_level'], len(ban_durations) - 1)
        duration_seconds = ban_durations[level] * 60
        state['ban_until'] = now + duration_seconds
        state['ban_level'] = min(level + 1, len(ban_durations) - 1)
        state['count'] = 0
        return 5, duration_seconds


def rate_limit_response(remaining):
    response = jsonify({
        'success': False,
        'message': f'IP因多次失败尝试已被封禁，请在 {remaining} 秒后重试。'
    })
    response.status_code = 429
    response.headers['Retry-After'] = str(remaining)
    return response


@app.route('/login', methods=['GET', 'POST'])
def login():
    # 检查是否已设置密码，如果没有，则重定向到注册页面
    db_path = app.config['DATABASE']
    if not os.path.exists(db_path):
        init_db()

    ip = request.remote_addr or 'unknown'
    if request.method == 'POST':
        remaining = remaining_ban_seconds(ip)
        if remaining:
            return rate_limit_response(remaining)

    with database_connection() as conn:
        c = conn.cursor()
        c.execute("SELECT value FROM settings WHERE key = 'password_hash'")
        password_hash_row = c.fetchone()

    if not password_hash_row:
        return redirect(url_for('register'))

    if request.method == 'POST':
        password = request.form.get('password')
        password_error = validate_password(password)
        if password_error:
            return jsonify({"success": False, "message": password_error}), 400

        if check_password_hash(password_hash_row[0], password):
            session.clear()
            session['logged_in'] = True
            csrf_token()
            logger.info(f"用户 {ip} 登录成功")
            # 登录成功后，重置该IP的失败尝试次数
            with login_attempts_lock:
                login_attempts.pop(ip, None)
            return jsonify({"success": True})

        count, duration = record_login_failure(ip)
        logger.warning("用户 %s 登录失败，尝试次数: %s", ip, count)
        if duration:
            logger.warning("IP %s 已被封禁 %s 秒", ip, duration)
            return rate_limit_response(duration)
        return jsonify({"success": False, "message": "密码错误"}), 401

    if session.get('logged_in'):
        return redirect(url_for('index'))
    return render_template('login.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if not os.path.exists(app.config['DATABASE']):
        init_db()
    # 检查是否已存在密码
    with database_connection() as conn:
        c = conn.cursor()
        c.execute("SELECT value FROM settings WHERE key = 'password_hash'")
        if c.fetchone() is not None:
            return redirect(url_for('login')) # 如果密码已存在，则重定向到登录

    announce_setup_token()
    if request.method == 'POST':
        provided_setup_token = request.form.get('setup_token')
        if (not isinstance(provided_setup_token, str) or
                not provided_setup_token.isascii() or
                len(provided_setup_token) > MAX_SETUP_TOKEN_LENGTH or
                not secrets.compare_digest(SETUP_TOKEN, provided_setup_token)):
            flash('初始化令牌无效', 'danger')
            return redirect(url_for('register'))

        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        password_error = validate_password(password)
        if password_error:
            flash(password_error, 'danger')
            return redirect(url_for('register'))

        if not isinstance(confirm_password, str) or not confirm_password:
            flash('确认密码不能为空', 'danger')
            return redirect(url_for('register'))
        
        if password != confirm_password:
            flash('两次输入的密码不一致', 'danger')
            return redirect(url_for('register'))

        password_hash = generate_password_hash(password)
        with database_connection() as conn:
            c = conn.cursor()
            c.execute(
                "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                ('password_hash', password_hash),
            )
            if c.rowcount != 1:
                flash('管理员已由另一请求完成初始化，请登录。', 'warning')
                return redirect(url_for('login'))

        session.clear()
        session['logged_in'] = True
        csrf_token()
        logger.info("初始密码设置成功，用户已自动登录")
        return redirect(url_for('index'))

    return render_template('register.html')


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    session.clear()
    return redirect(url_for('login'))

# --- 前端页面 ---

@app.route('/')
@login_required
def index():
    logger.info("渲染 index.html")
    return render_template('index.html')

@app.route('/favicon.ico')
def favicon():
    return send_from_directory(os.path.join(app.root_path, 'static'),
                               'favicon.svg', mimetype='image/svg+xml')

# 主入口
if __name__ == '__main__':
    init_db()
    autostart_connections()
    
    try:
        logger.info("使用 Waitress 启动 Natter WebUI 服务")
        serve(app, host='*', port=5000)
    except NameError:
        logger.error("服务启动失败: 'serve' 未定义。请确保 waitress 已正确安装并导入。")
        sys.exit(1)
    except Exception as e:
        logger.error(f"服务启动失败: {str(e)}")
        sys.exit(1)
