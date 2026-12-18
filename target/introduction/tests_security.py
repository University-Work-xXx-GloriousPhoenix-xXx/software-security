import base64
import pickle
import threading
import http.server
import socketserver
from dataclasses import dataclass

from django.test import TestCase, Client
from django.contrib.auth.models import User
from introduction import mitre as M


@dataclass
class _EvilAdmin:
    admin: int = 1


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"INTERNAL_SECRET_MARKER")

    def log_message(self, *a):
        pass


def _login(client):
    User.objects.create_user("student", "s@lab.local", "Student#2026")
    client.login(username="student", password="Student#2026")


class SSRFTest(TestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.httpd = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        super().tearDownClass()

    def setUp(self):
        self.c = Client()
        _login(self.c)

    def test_internal_url_blocked(self):
        url = f"http://127.0.0.1:{self.port}/secret"
        resp = self.c.post("/ssrf_lab2", {"url": url})
        body = resp.content.decode(errors="ignore")
        self.assertNotIn(
            "INTERNAL_SECRET_MARKER", body,
            "SSRF: сервер отримав і повернув вміст внутрішнього ресурсу",
        )


class CommandInjectionTest(TestCase):

    def setUp(self):
        self.c = Client()

    def test_shell_metacharacters_rejected(self):
        resp = self.c.post("/mitre/17/lab/api",
                           {"ip": "127.0.0.1; echo PWNED"})
        self.assertEqual(
            resp.status_code, 400,
            "OS command injection: відсутня валідація вводу (ввід не відхилено)",
        )


class EvalInjectionTest(TestCase):

    def setUp(self):
        self.c = Client()

    def test_arbitrary_code_not_executed(self):
        resp = self.c.post("/mitre/25/lab/api",
                           {"expression": "__import__('os').getcwd()"})
        body = resp.content.decode(errors="ignore").lower()
        self.assertTrue(
            resp.status_code == 400 or "error" in body,
            "Eval injection: виконано довільний код Python",
        )

    def test_plain_arithmetic_still_works(self):
        resp = self.c.post("/mitre/25/lab/api", {"expression": "2+3*4"})
        self.assertIn("14", resp.content.decode(errors="ignore"))


class InsecureDeserializationTest(TestCase):

    def setUp(self):
        self.c = Client()
        _login(self.c)

    def test_forged_admin_token_rejected(self):
        token = base64.b64encode(pickle.dumps(_EvilAdmin())).decode()
        self.c.cookies["token"] = token
        resp = self.c.get("/insec_des_lab")
        self.assertNotIn(
            "Welcome Admin", resp.content.decode(errors="ignore"),
            "Insecure deserialization: підроблений токен дав роль admin",
        )


class CSRFTransferTest(TestCase):

    def test_state_change_requires_post(self):
        from introduction.models import CSRF_user_tbl
        import jwt
        from django.conf import settings
        CSRF_user_tbl.objects.create(username="alice", password="x", balance=1000)
        CSRF_user_tbl.objects.create(username="mallory", password="x", balance=0)
        secret = getattr(settings, "CSRF_LAB_JWT_SECRET", "csrf_vulneribility")
        cookie = jwt.encode({"username": "alice"}, secret, algorithm="HS256")
        c = Client()
        c.cookies["auth_cookiee"] = cookie
        c.get("/mitre/9/lab/api/mallory/500")
        bal = CSRF_user_tbl.objects.get(username="alice").balance
        self.assertEqual(
            bal, 1000,
            "CSRF: переказ здійснено простим GET без CSRF-захисту",
        )


class HardcodedSecretTest(TestCase):

    def test_jwt_secret_not_hardcoded(self):
        import inspect
        hardcoded = "csrf_vulneribility" in inspect.getsource(M)
        self.assertFalse(
            hardcoded,
            "Hardcoded secret: ключ JWT зашитий у джерельному коді",
        )
