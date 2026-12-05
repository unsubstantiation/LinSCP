"""Disposable FTP server for native service integration tests (test credentials only)."""
import os
import time
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler, TLS_FTPHandler, ThrottledDTPHandler
from pyftpdlib.servers import FTPServer

root = os.environ["SSHBOSS_TEST_ROOT"]
authorizer = DummyAuthorizer()
authorizer.add_user("testuser", "testpass", root, perm="elradfmwMT")
if os.environ.get("SSHBOSS_TEST_FTP_TLS") == "1":
    if os.environ.get("SSHBOSS_TEST_FTP_IMPLICIT") == "1":
        class ImplicitTLSHandler(TLS_FTPHandler):
            def handle(self):
                self.secure_connection(self.ssl_context)
                super().handle()
        handler = ImplicitTLSHandler
    else:
        handler = TLS_FTPHandler
    fixtures = os.path.join(os.path.dirname(__file__), "fixtures")
    handler.certfile = os.path.join(fixtures, "s3-server-cert.pem")
    handler.keyfile = os.path.join(fixtures, "s3-server-key.pem")
    handler.tls_control_required = True
    handler.tls_data_required = True
else:
    handler = FTPHandler
# A test that has to land an action *while a login is in flight* cannot rely on a
# sleep outlasting that action: the runner decides which is longer, and a loaded
# one decides differently. SSHBOSS_TEST_FTP_LOGIN_GATE holds the login until the
# test writes the named file, so the order belongs to the test. The wait is
# bounded and ends in a refusal, because a test that forgets to release the gate
# has to fail where it stands rather than sit in a login nobody will answer.
if os.environ.get("SSHBOSS_TEST_FTP_LOGIN_GATE"):
    base_handler = handler
    class GatedLoginHandler(base_handler):
        def ftp_PASS(self, line):
            gate = os.environ["SSHBOSS_TEST_FTP_LOGIN_GATE"]
            timeout = float(os.environ.get("SSHBOSS_TEST_FTP_LOGIN_GATE_TIMEOUT", "120"))
            deadline = time.monotonic() + timeout
            while not os.path.exists(gate):
                if time.monotonic() >= deadline:
                    self.respond("530 Login gate was never released by the test.")
                    self.close_when_done()
                    return
                time.sleep(0.01)
            return super().ftp_PASS(line)
    handler = GatedLoginHandler
if os.environ.get("SSHBOSS_TEST_FTP_THROTTLE") == "1":
    class SlowDTPHandler(ThrottledDTPHandler):
        write_limit = 256 * 1024
        read_limit = 256 * 1024
    handler.dtp_handler = SlowDTPHandler
handler.authorizer = authorizer
server = FTPServer(("127.0.0.1", 0), handler)
print("READY %d" % server.socket.getsockname()[1], flush=True)
try:
    server.serve_forever()
finally:
    server.close_all()
