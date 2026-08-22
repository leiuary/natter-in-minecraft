import json
import io
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock


WEBUI_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if WEBUI_DIR not in sys.path:
    sys.path.insert(0, WEBUI_DIR)

import app as webapp


class WebAppSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_config = {
            'DATABASE': webapp.app.config['DATABASE'],
            'LOG_DIR': webapp.app.config['LOG_DIR'],
            'TESTING': webapp.app.config.get('TESTING'),
        }
        log_dir = os.path.join(self.temp_dir.name, 'logs')
        os.makedirs(log_dir)
        webapp.app.config.update(
            DATABASE=os.path.join(self.temp_dir.name, 'natter.db'),
            LOG_DIR=log_dir,
            TESTING=True,
        )
        webapp.init_db()
        with webapp.login_attempts_lock:
            webapp.login_attempts.clear()
        self.client = webapp.app.test_client()

    def tearDown(self):
        webapp.app.config.update(self.original_config)
        with webapp.login_attempts_lock:
            webapp.login_attempts.clear()
        self.temp_dir.cleanup()

    def authenticate(self, token='test-csrf-token'):
        with self.client.session_transaction() as session:
            session.clear()
            session['logged_in'] = True
            session['_csrf_token'] = token
        return {'X-CSRF-Token': token}

    def set_password_hash(self, value='test-hash'):
        with webapp.database_connection() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES ('password_hash', ?)",
                (value,),
            )

    def test_health_is_public_and_minimal(self):
        response = self.client.get('/api/health')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {'status': 'ok'})

    def test_health_reports_database_failure(self):
        with webapp.database_connection() as conn:
            conn.execute('DROP TABLE settings')

        response = self.client.get('/api/health')

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json(), {'status': 'error'})

    def test_connections_api_requires_json_authentication(self):
        response = self.client.get('/api/connections')

        self.assertEqual(response.status_code, 401)
        self.assertTrue(response.is_json)
        self.assertEqual(response.get_json()['error'], 'Authentication required')

        unsafe_response = self.client.post('/api/connections', json={})
        self.assertEqual(unsafe_response.status_code, 401)
        self.assertEqual(unsafe_response.get_json()['error'], 'Authentication required')

    def test_unsafe_api_request_requires_csrf_token(self):
        self.authenticate()

        response = self.client.post(
            '/api/connections',
            json={'name': 'demo', 'command': 'python natter.py', 'params': None},
        )

        self.assertEqual(response.status_code, 403)
        self.assertIn('CSRF', response.get_json()['error'])

    def test_request_body_size_is_limited(self):
        self.set_password_hash()
        token = 'body-limit-csrf-token'
        with self.client.session_transaction() as session:
            session['_csrf_token'] = token

        response = self.client.post(
            '/login',
            data={'password': 'x' * (70 * 1024), 'csrf_token': token},
        )

        self.assertEqual(response.status_code, 413)
        self.assertTrue(response.is_json)

    def test_connection_payload_validates_ports_and_uses_absolute_script(self):
        headers = self.authenticate()
        invalid = self.client.post(
            '/api/connections',
            headers=headers,
            json={'name': 'bad', 'params': {'b': '8080; calc'}, 'autostart': False},
        )
        self.assertEqual(invalid.status_code, 400)

        arbitrary_command = self.client.post(
            '/api/connections',
            headers=headers,
            json={
                'name': 'unsafe',
                'command': 'sh -c "echo unsafe; python natter.py"',
                'params': None,
            },
        )
        self.assertEqual(arbitrary_command.status_code, 400)

        valid = self.client.post(
            '/api/connections',
            headers=headers,
            json={'name': 'safe', 'params': {'b': '8080'}, 'autostart': False},
        )
        self.assertEqual(valid.status_code, 201)
        with webapp.database_connection(sqlite3.Row) as conn:
            row = conn.execute("SELECT command, params FROM connections").fetchone()
        self.assertIn(os.path.join(WEBUI_DIR, 'natter.py'), row['command'])
        self.assertEqual(json.loads(row['params']), {'b': '8080'})

    def test_params_match_natter_cli_and_repeat_stun_servers(self):
        notify_script = os.path.join(WEBUI_DIR, 'natter.py')
        params = {
            'v': True,
            'q': True,
            'u': True,
            'U': True,
            'k': '86401',
            's': ['stun.example.com', 'stun2.example.com:3478'],
            'h': 'keepalive.example.com:80',
            'e': notify_script,
            'i': 'Ethernet 2',
            'b': '00080',
            'm': 'sudo-nftables-snat',
            't': '127.1',
            'p': 0,
            'r': True,
            'target_os': 'windows',
        }

        self.assertIsNone(webapp.validate_params(params))
        self.assertEqual(
            webapp.build_command_argv_from_params(params),
            [
                sys.executable, os.path.join(WEBUI_DIR, 'natter.py'),
                '-v', '-q', '-u', '-U', '-k', '86401',
                '-s', 'stun.example.com', '-s', 'stun2.example.com:3478',
                '-h', 'keepalive.example.com:80', '-e', notify_script,
                '-i', 'Ethernet 2', '-b', '00080',
                '-m', 'sudo-nftables-snat', '-t', '127.1',
                '-p', '0', '-r',
            ],
        )

        scalar_stun = webapp.build_command_argv_from_params({'s': 'stun.example.com:3478'})
        self.assertEqual(scalar_stun[-2:], ['-s', 'stun.example.com:3478'])

    def test_params_enforce_natter_types_ranges_and_method_names(self):
        expected_methods = {
            'none', 'test',
            'iptables', 'sudo-iptables', 'iptables-snat', 'sudo-iptables-snat',
            'nftables', 'sudo-nftables', 'nftables-snat', 'sudo-nftables-snat',
            'socat', 'gost', 'socket',
        }
        self.assertEqual(webapp.NATTER_FORWARD_METHODS, expected_methods)

        for method in expected_methods:
            with self.subTest(method=method):
                self.assertIsNone(webapp.validate_params({'m': method}))

        valid_cases = (
            {'k': 86401},
            {'k': '+15'},
            {'b': 0, 'p': 65535},
            {'b': '+80'},
            {'s': []},
            {'s': ['stun.example.com:0', 'stun2.example.com:65535']},
            {'h': 'keepalive.example.com:0'},
            {'e': 'natter.py'},
            {'i': 'Ethernet 2'},
            {'t': '127.1'},
            {'u': True, 'r': True},
        )
        for params in valid_cases:
            with self.subTest(valid=params):
                self.assertIsNone(webapp.validate_params(params))

        invalid_cases = (
            {'unknown': 'value'},
            {'v': 1},
            {'k': 0},
            {'k': -1},
            {'k': 'not-an-integer'},
            {'b': -1},
            {'p': 65536},
            {'b': 1.5},
            {'s': 123},
            {'s': ['stun.example.com', 123]},
            {'s': ['stun.example.com:65536']},
            {'h': 'keepalive.example.com:not-a-port'},
            {'e': 'missing-notify-script'},
            {'i': 123},
            {'m': 'unsupported'},
            {'t': 'localhost'},
            {'target_os': 'macos'},
        )
        for params in invalid_cases:
            with self.subTest(invalid=params):
                self.assertIsNotNone(webapp.validate_params(params))

        with self.assertRaises(ValueError):
            webapp.build_command_argv_from_params({'m': 'unsupported'})

    def test_start_uses_argv_without_shell_and_closes_log_handle(self):
        with webapp.database_connection() as conn:
            cursor = conn.execute(
                "INSERT INTO connections (name, command, params) VALUES (?, ?, ?)",
                ('safe', 'unused display command', '{}'),
            )
            connection_id = cursor.lastrowid

        output_pipe = io.BytesIO()
        parent = SimpleNamespace(
            pid=1234,
            stdout=output_pipe,
            poll=lambda: None,
            terminate=lambda: None,
        )
        natter_process = mock.Mock(pid=4321)
        natter_process.create_time.return_value = 123.5
        with mock.patch.object(webapp.subprocess, 'Popen', return_value=parent) as popen, \
                mock.patch.object(webapp, 'find_started_natter_process', return_value=natter_process):
            success, _ = webapp.start_connection(connection_id)

        self.assertTrue(success)
        args, kwargs = popen.call_args
        self.assertEqual(args[0], [sys.executable, os.path.join(WEBUI_DIR, 'natter.py')])
        self.assertIs(kwargs['shell'], False)
        self.assertEqual(kwargs['cwd'], WEBUI_DIR)
        self.assertIs(kwargs['stdout'], webapp.subprocess.PIPE)
        for _ in range(20):
            if output_pipe.closed:
                break
            time.sleep(0.01)
        self.assertTrue(output_pipe.closed)
        with webapp.database_connection() as conn:
            saved = conn.execute(
                "SELECT pid, process_create_time FROM connections WHERE id = ?",
                (connection_id,),
            ).fetchone()
        self.assertEqual(saved, (4321, 123.5))

    def test_process_log_writer_flushes_small_output_while_process_is_running(self):
        log_file = os.path.join(webapp.app.config['LOG_DIR'], 'streaming.log')
        process = subprocess.Popen(
            [
                sys.executable,
                '-u',
                '-c',
                "import time; print('ready', flush=True); time.sleep(10)",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        writer = webapp.start_process_log_writer(process.stdout, log_file)

        try:
            content = ''
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                if os.path.exists(log_file):
                    with open(log_file, encoding='utf-8') as handle:
                        content = handle.read()
                    if 'ready' in content:
                        break
                time.sleep(0.02)
            self.assertIn('ready', content)
            self.assertIsNone(process.poll())
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=2)
            writer.join(timeout=2)

    def test_connection_start_is_serialized_per_connection(self):
        active = 0
        max_active = 0
        state_lock = threading.Lock()

        def fake_start(connection_id):
            nonlocal active, max_active
            with state_lock:
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.04)
            with state_lock:
                active -= 1
            return True, str(connection_id)

        with mock.patch.object(webapp, '_start_connection_unlocked', side_effect=fake_start):
            first = threading.Thread(target=webapp.start_connection, args=(7,))
            second = threading.Thread(target=webapp.start_connection, args=(7,))
            first.start()
            second.start()
            first.join()
            second.join()

        self.assertEqual(max_active, 1)

    def test_process_identity_requires_the_script_argument(self):
        wrong = mock.Mock()
        wrong.name.return_value = 'python.exe'
        wrong.cmdline.return_value = ['python', 'worker.py', '--config', 'natter.py']
        self.assertFalse(webapp.is_natter_process(wrong))

        managed = mock.Mock()
        managed.name.return_value = 'python.exe'
        managed.cmdline.return_value = [
            sys.executable,
            os.path.join(WEBUI_DIR, 'natter.py'),
            '-v',
        ]
        managed.create_time.return_value = 42.0
        self.assertTrue(webapp.is_natter_process(managed, 42.0))

    def test_stop_refuses_pid_with_wrong_identity_and_clears_record(self):
        with webapp.database_connection() as conn:
            cursor = conn.execute(
                "INSERT INTO connections (name, command, pid, process_create_time) "
                "VALUES (?, ?, ?, ?)",
                ('stale', 'python natter.py', 1234, 99.0),
            )
            connection_id = cursor.lastrowid

        with mock.patch.object(webapp, 'get_natter_process', return_value=None):
            success, message = webapp.stop_connection(connection_id)

        self.assertFalse(success)
        self.assertIn('身份不匹配', message)
        with webapp.database_connection() as conn:
            saved = conn.execute(
                "SELECT pid, process_create_time FROM connections WHERE id = ?",
                (connection_id,),
            ).fetchone()
        self.assertEqual(saved, (None, None))

    def test_process_control_requires_a_create_time_identity(self):
        with mock.patch.object(webapp.psutil, 'Process') as process_factory:
            self.assertIsNone(webapp.get_natter_process(1234, None))
            process_factory.assert_not_called()

        headers = self.authenticate()
        with mock.patch.object(webapp.psutil, 'Process') as process_factory:
            response = self.client.post(
                '/api/processes/1234/stop',
                json={},
                headers=headers,
            )

        self.assertEqual(response.status_code, 400)
        self.assertIn('进程创建时间', response.get_json()['message'])
        process_factory.assert_not_called()

    def test_login_ban_is_minutes_and_checked_before_password_hash(self):
        self.set_password_hash()
        token = 'login-csrf-token'
        with self.client.session_transaction() as session:
            session['_csrf_token'] = token

        with mock.patch.object(webapp, 'check_password_hash', return_value=False) as checker:
            responses = [
                self.client.post(
                    '/login',
                    data={'password': 'wrong', 'csrf_token': token},
                )
                for _ in range(5)
            ]
            self.assertEqual(responses[-1].status_code, 429)
            self.assertEqual(checker.call_count, 5)

            state = webapp.login_attempts['127.0.0.1']
            self.assertGreaterEqual(state['ban_until'] - time.time(), 55)

            banned = self.client.post(
                '/login',
                data={'password': 'wrong', 'csrf_token': token},
            )
            self.assertEqual(banned.status_code, 429)
            self.assertEqual(checker.call_count, 5)

    def test_password_policy_only_requires_nonempty_with_resource_cap(self):
        self.assertIsNone(webapp.validate_password('x'))
        self.assertIsNone(webapp.validate_password(' '))
        self.assertIsNone(webapp.validate_password('x' * webapp.MAX_PASSWORD_LENGTH))
        self.assertIsNotNone(webapp.validate_password(''))
        self.assertIsNotNone(webapp.validate_password(None))
        self.assertIsNotNone(
            webapp.validate_password('x' * (webapp.MAX_PASSWORD_LENGTH + 1))
        )

    def test_registration_accepts_single_character_password(self):
        token = 'register-csrf-token'
        with self.client.session_transaction() as session:
            session['_csrf_token'] = token

        response = self.client.post(
            '/register',
            data={
                'setup_token': webapp.SETUP_TOKEN,
                'password': 'x',
                'confirm_password': 'x',
                'csrf_token': token,
            },
        )

        self.assertEqual(response.status_code, 302)
        with webapp.database_connection() as conn:
            stored = conn.execute(
                "SELECT value FROM settings WHERE key = 'password_hash'"
            ).fetchone()
        self.assertIsNotNone(stored)
        self.assertTrue(webapp.check_password_hash(stored[0], 'x'))

    def test_login_uses_the_same_password_policy(self):
        self.set_password_hash(webapp.generate_password_hash('x'))
        token = 'password-policy-login-csrf-token'
        with self.client.session_transaction() as session:
            session['_csrf_token'] = token

        empty = self.client.post(
            '/login',
            data={'password': '', 'csrf_token': token},
        )
        oversized = self.client.post(
            '/login',
            data={
                'password': 'x' * (webapp.MAX_PASSWORD_LENGTH + 1),
                'csrf_token': token,
            },
        )
        accepted = self.client.post(
            '/login',
            data={'password': 'x', 'csrf_token': token},
        )

        self.assertEqual(empty.status_code, 400)
        self.assertEqual(oversized.status_code, 400)
        self.assertEqual(accepted.status_code, 200)
        self.assertTrue(accepted.get_json()['success'])

    def test_registration_requires_setup_token_and_succeeds_once(self):
        token = 'register-setup-csrf-token'
        with self.client.session_transaction() as session:
            session['_csrf_token'] = token

        rejected = self.client.post(
            '/register',
            data={
                'setup_token': '错误令牌',
                'password': 'strong-password-value',
                'confirm_password': 'strong-password-value',
                'csrf_token': token,
            },
        )
        self.assertEqual(rejected.status_code, 302)

        accepted = self.client.post(
            '/register',
            data={
                'setup_token': webapp.SETUP_TOKEN,
                'password': 'strong-password-value',
                'confirm_password': 'strong-password-value',
                'csrf_token': token,
            },
        )
        self.assertEqual(accepted.status_code, 302)
        self.assertTrue(accepted.headers['Location'].endswith('/'))
        with self.client.session_transaction() as session:
            self.assertTrue(session.get('logged_in'))
        with webapp.database_connection() as conn:
            stored = conn.execute(
                "SELECT value FROM settings WHERE key = 'password_hash'"
            ).fetchone()
        self.assertIsNotNone(stored)

        self.assertEqual(self.client.get('/register').status_code, 302)

    def test_log_tail_is_bounded(self):
        log_file = os.path.join(self.temp_dir.name, 'large.log')
        with open(log_file, 'wb') as handle:
            handle.write(b'old-line\n')
            handle.write(b'x' * (webapp.MAX_LOG_RESPONSE_BYTES + 1024))
            handle.write(b'\nlast-line\n')

        content = webapp.read_log_tail(log_file)

        self.assertIn('仅显示最后', content)
        self.assertTrue(content.endswith('last-line\n'))
        self.assertLessEqual(
            len(content.encode('utf-8')),
            webapp.MAX_LOG_RESPONSE_BYTES + 128,
        )

    def test_udp_port_check_uses_udp_sockets(self):
        headers = self.authenticate()
        connection = SimpleNamespace(
            laddr=SimpleNamespace(port=25565),
            status='NONE',
            pid=42,
        )
        process = SimpleNamespace(
            pid=42,
            name=lambda: 'minecraft',
            username=lambda: 'tester',
            create_time=lambda: 1.0,
        )
        with mock.patch.object(webapp.psutil, 'net_connections', return_value=[connection]) as finder, \
                mock.patch.object(webapp.psutil, 'Process', return_value=process):
            response = self.client.get(
                '/api/port/25565/processes?protocol=udp',
                headers=headers,
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()[0]['pid'], 42)
        finder.assert_called_once_with(kind='udp')

    def test_change_password_logs_out_existing_session(self):
        old_password = 'o'
        self.set_password_hash(webapp.generate_password_hash(old_password))
        headers = self.authenticate()

        response = self.client.post(
            '/api/change-password',
            headers=headers,
            json={
                'old_password': old_password,
                'new_password': ' ',
            },
        )

        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as session:
            self.assertNotIn('logged_in', session)
            self.assertNotIn('_csrf_token', session)
        with webapp.database_connection() as conn:
            stored = conn.execute(
                "SELECT value FROM settings WHERE key = 'password_hash'"
            ).fetchone()
        self.assertTrue(webapp.check_password_hash(stored[0], ' '))

    def test_security_headers_include_nonce_based_csp(self):
        self.set_password_hash()
        response = self.client.get('/login')

        self.assertEqual(response.status_code, 200)
        self.assertIn("script-src 'self' 'nonce-", response.headers['Content-Security-Policy'])
        self.assertNotIn('cdn.jsdelivr.net', response.headers['Content-Security-Policy'])
        self.assertEqual(response.headers['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(response.headers['X-Frame-Options'], 'DENY')


if __name__ == '__main__':
    unittest.main()
