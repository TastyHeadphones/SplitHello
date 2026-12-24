"""Sends many requests at once through the proxy, to a server on this machine:
    python3 tests/load.py <proxy port> [requests] [at once]
Fails unless every one is answered in full."""
import http.client
import http.server
import socketserver
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

port = int(sys.argv[1])
total = int(sys.argv[2]) if len(sys.argv) > 2 else 3000
at_once = int(sys.argv[3]) if len(sys.argv) > 3 else 60
BODY = bytes(range(256)) * 256  # 64 KB


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *_):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    request_queue_size = 512


server = Server(("127.0.0.1", 0), Page)
threading.Thread(target=server.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{server.server_port}/"


def fetch(_):
    began = time.monotonic()
    try:
        proxy = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        proxy.request("GET", url, headers={"Connection": "close"})
        good = proxy.getresponse().read() == BODY
        proxy.close()
        return good, time.monotonic() - began
    except OSError as error:
        return repr(error), time.monotonic() - began
    except http.client.HTTPException as error:
        return repr(error), time.monotonic() - began


began = time.monotonic()
with ThreadPoolExecutor(at_once) as pool:
    results = list(pool.map(fetch, range(total)))
bad = [good for good, _ in results if good is not True]
times = sorted(took for _, took in results)
print(f"{total} requests, {at_once} at once, {time.monotonic() - began:.1f} s: {len(bad)} failed, "
      f"half within {times[total // 2] * 1000:.0f} ms, 99% within {times[total * 99 // 100] * 1000:.0f} ms", bad[:3])
sys.exit(1 if bad else 0)
