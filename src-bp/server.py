#!/usr/bin/env python3
"""
Burp Suite Practice - Local HTTP Server
Features: Handle GET/POST/PUT/DELETE/PATCH/OPTIONS methods
          Print all request headers and body to console
          Handle file upload, Cookie set/read, redirect
Bind: localhost:8080
"""

import http.server
import json
import os
import sys
import urllib.parse
import datetime
import cgi
import tempfile
import socketserver
from pathlib import Path

# Global variables - store comments and upload records (simulate database)
stored_comments = []
stored_uploads = []
stored_xss_messages = []
counter = 0

ROOT_DIR = Path(__file__).parent.resolve()
UPLOAD_DIR = ROOT_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)


def print_banner(host, port):
    banner = f"""
+-----------------------------------------------------+
|         Burp Suite Practice Platform - Server        |
|                                                     |
|  Server URL: http://{host}:{port}                   |
|  Homepage:   http://{host}:{port}/index.html        |
|                                                     |
|  All request headers and body will be printed       |
|  to console in real-time                            |
|  Open Burp Suite to start packet capture practice   |
|                                                     |
|  Press Ctrl+C to stop server                        |
+-----------------------------------------------------+
"""
    print(banner)


class RequestHandler(http.server.BaseHTTPRequestHandler):
    """Custom request handler"""

    def log_message(self, format, *args):
        """Override default logging, use custom format"""
        pass  # We use custom print in handle_XXX methods

    # --- General request printing ---

    def print_request(self, method, body=""):
        global counter
        counter += 1
        separator = "=" * 70
        print(f"\n{separator}")
        print(f"[#{counter}] {method} {self.path}  -- {datetime.datetime.now().strftime('%H:%M:%S')}")
        print(f"Client: {self.client_address[0]}:{self.client_address[1]}")
        print(f"{separator}")
        print(">>> Request Headers:")
        for key, value in self.headers.items():
            print(f"    {key}: {value}")
        if body:
            print("\n>>> Request Body:")
            print(body[:2000])
            if len(body) > 2000:
                print(f"    ... (truncated, total {len(body)} bytes)")
        print(f"{separator}")

    def print_response(self, status, extra=""):
        print(f"<<< Response Status: {status} {extra}")

    # --- General utility methods ---

    def send_json(self, data, status=200, extra_headers=None):
        body = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", len(body))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, html_str, status=200, extra_headers=None):
        body = html_str.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", len(body))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def serve_file(self, filepath):
        """Return static file"""
        path = Path(filepath)
        if not path.is_file():
            self.send_json({"error": "File not found", "path": filepath}, 404)
            return
        content_type_map = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css",
            ".js": "application/javascript",
            ".json": "application/json",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".gif": "image/gif",
            ".txt": "text/plain; charset=utf-8",
        }
        ext = path.suffix.lower()
        content_type = content_type_map.get(ext, "application/octet-stream")
        with open(path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", len(data))
        self.end_headers()
        self.wfile.write(data)

    def get_body(self):
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 0:
            body = self.rfile.read(content_length)
            return body
        return b""

    def parse_form(self, body):
        """Parse application/x-www-form-urlencoded or query string"""
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        return dict(urllib.parse.parse_qsl(body))

    def parse_multipart(self):
        """Parse multipart/form-data"""
        content_type = self.headers.get("Content-Type", "")
        if "multipart/form-data" not in content_type:
            return {}, None

        # Extract boundary
        boundary = None
        for part in content_type.split(";"):
            part = part.strip()
            if part.startswith("boundary="):
                boundary = part[len("boundary="):].strip('"')
                break
        if not boundary:
            return {}, None

        body = self.get_body()
        if not body:
            return {}, None

        # Manual multipart parsing
        boundary_bytes = boundary.encode("utf-8")
        parts = body.split(b"--" + boundary_bytes)

        fields = {}
        file_data = None
        for part in parts:
            if not part or part == b"--\r\n" or part == b"--":
                continue
            # Split header and body
            if b"\r\n\r\n" in part:
                header_section, content = part.split(b"\r\n\r\n", 1)
                content = content.rstrip(b"\r\n")
            else:
                continue

            header_text = header_section.decode("utf-8", errors="replace")
            headers = {}
            for line in header_text.split("\r\n"):
                if ":" in line:
                    key, val = line.split(":", 1)
                    headers[key.strip().lower()] = val.strip()

            disposition = headers.get("content-disposition", "")
            name = None
            filename = None
            for item in disposition.split(";"):
                item = item.strip()
                if item.startswith("name="):
                    name = item[len("name="):].strip('"')
                elif item.startswith("filename="):
                    filename = item[len("filename="):].strip('"')

            if filename:
                file_data = {
                    "name": name,
                    "filename": filename,
                    "data": content,
                    "content_type": headers.get("content-type", "application/octet-stream"),
                }
            elif name:
                fields[name] = content.decode("utf-8", errors="replace")

        return fields, file_data

    def parse_body(self):
        """Intelligent request body parsing"""
        body_bytes = self.get_body()
        content_type = self.headers.get("Content-Type", "")

        if not body_bytes:
            return {}

        if "application/json" in content_type:
            body_str = body_bytes.decode("utf-8", errors="replace")
            try:
                return json.loads(body_str)
            except json.JSONDecodeError:
                return {"_raw": body_str}

        if "application/x-www-form-urlencoded" in content_type:
            return self.parse_form(body_bytes)

        if "multipart/form-data" in content_type:
            fields, file_data = self.parse_multipart()
            if file_data:
                fields["_file"] = file_data
            return fields

        # Other cases return raw text
        body_str = body_bytes.decode("utf-8", errors="replace")
        return {"_raw": body_str}

    def set_cookies(self, cookies):
        for name, value in cookies.items():
            self.send_header("Set-Cookie", f"{name}={value}; Path=/")

    # --- HTTP method dispatch ---

    def do_GET(self):
        self.print_request("GET")
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        params = urllib.parse.parse_qs(parsed.query)
        # Flatten query params
        query = {k: v[0] if len(v) == 1 else v for k, v in params.items()}

        # Routing
        if path == "/" or path == "/index.html":
            self.serve_file(ROOT_DIR / "index.html")

        elif path.endswith(".html") or path.endswith(".css"):
            filepath = ROOT_DIR / path.lstrip("/")
            self.serve_file(filepath)

        elif path == "/search":
            q = query.get("q", "")
            result = {
                "success": True,
                "query": q,
                "params": query,
                "results": [
                    {"title": f"Search result: {q}", "url": "#", "snippet": f"About {q} search result..."},
                    {"title": f"{q} related article", "url": "#", "snippet": "This is a related article..."},
                ] if q else [],
                "message": "Check GET request Query String in Burp Suite" if q else "No search keyword provided",
            }
            if not q and not query:
                self.serve_file(ROOT_DIR / "search.html")
            else:
                self.send_json(result)
            self.print_response("200 OK")

        elif path == "/login":
            self.serve_file(ROOT_DIR / "login.html")

        elif path == "/redirect":
            redirect_type = query.get("type", "302")
            target = query.get("target", "/index.html")
            status_map = {"301": 301, "302": 302, "303": 303, "307": 307, "308": 308}
            status = status_map.get(redirect_type, 302)

            if status in (301, 308):
                location = target
                self.send_response(status)
                self.send_header("Location", location)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(f"Redirect {status} to {location}".encode())
                self.print_response(f"{status} Redirect -> {location}")
                print("    Note: 301/308 are permanent redirects, browser may cache, subsequent requests may bypass server!")
            else:
                location = target
                self.send_response(status)
                self.send_header("Location", location)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(f"Redirect {status} to {location}".encode())
                self.print_response(f"{status} Redirect -> {location}")

        elif path == "/api/users":
            self.send_json({
                "users": [
                    {"id": 1, "name": "admin", "email": "admin@example.com", "role": "admin"},
                    {"id": 2, "name": "testuser", "email": "test@example.com", "role": "user"},
                    {"id": 3, "name": "guest", "email": "guest@example.com", "role": "guest"},
                ],
            })
            self.print_response("200 OK")

        elif path.startswith("/api/users/"):
            user_id = path.split("/")[-1]
            self.send_json({"user": {"id": int(user_id), "name": "testuser", "email": "test@example.com"}})
            self.print_response("200 OK")

        elif path == "/api/articles":
            self.send_json({
                "articles": [
                    {"id": 1, "title": "HTTP Protocol Basics", "author": "admin"},
                    {"id": 2, "title": "Burp Suite Usage Guide", "author": "testuser"},
                    {"id": 3, "title": "Common Web Vulnerability Analysis", "author": "admin"},
                ],
            })
            self.print_response("200 OK")

        elif path.startswith("/api/articles/"):
            article_id = path.split("/")[-1]
            self.send_json({"article": {"id": int(article_id), "title": "Test Article", "content": "Article content..."}})
            self.print_response("200 OK")

        elif path == "/api/comments":
            self.send_json({"comments": stored_comments})
            self.print_response("200 OK")

        elif path == "/api/uploads":
            self.send_json({"uploads": stored_uploads})
            self.print_response("200 OK")

        elif path == "/api/cookie/read":
            cookies = self.headers.get("Cookie", "")
            cookie_dict = {}
            if cookies:
                for item in cookies.split(";"):
                    item = item.strip()
                    if "=" in item:
                        k, v = item.split("=", 1)
                        cookie_dict[k.strip()] = v.strip()
            self.send_json({"cookies": cookie_dict, "raw": cookies})
            self.print_response("200 OK")

        elif path == "/api/cookie/set":
            name = query.get("name", "test")
            value = query.get("value", "value")
            secure = query.get("secure", "0") == "1"
            httponly = query.get("httponly", "0") == "1"
            cookie_val = f"{name}={value}; Path=/"
            if secure:
                cookie_val += "; Secure"
            if httponly:
                cookie_val += "; HttpOnly"
            self.send_json({"message": "Cookie set", "cookie": cookie_val}, 200, {"Set-Cookie": cookie_val})
            self.print_response("200 OK (Set-Cookie)")

        elif path == "/api/cookie/clear":
            self.send_json({"message": "Cookies cleared via max-age=0"}, 200, {
                "Set-Cookie": "sessionId=; Path=/; Max-Age=0, testUser=; Path=/; Max-Age=0"
            })
            self.print_response("200 OK (Clear Cookies)")

        elif path == "/api/headers":
            headers_dict = dict(self.headers)
            self.send_json({
                "method": "GET",
                "url": self.path,
                "headers": headers_dict,
                "client": f"{self.client_address[0]}:{self.client_address[1]}",
            })
            self.print_response("200 OK")

        elif path == "/xss/reflect":
            name = query.get("name", "")
            self.send_json({"output": f"Hello, {name}!", "name": name})
            self.print_response("200 OK")

        elif path == "/xss/messages":
            self.send_json({"messages": stored_xss_messages})
            self.print_response("200 OK")

        elif path == "/api/resource":
            self.send_json({"resource": "test", "method": "GET", "message": "GET request successful"})
            self.print_response("200 OK")

        else:
            self.send_json({"error": "Not Found", "path": path}, 404)
            self.print_response("404 Not Found")

    def do_POST(self):
        body = self.parse_body()
        body_str = json.dumps(body, ensure_ascii=False, indent=2) if isinstance(body, dict) else str(body)
        self.print_request("POST", body_str)

        path = urllib.parse.urlparse(self.path).path

        if path == "/login":
            username = body.get("username", "")
            password = body.get("password", "")
            if username == "admin" and password == "admin123":
                self.set_cookies({"sessionId": f"admin_session_{datetime.datetime.now().timestamp()}"})
                self.send_json({
                    "success": True,
                    "message": "Login successful!",
                    "user": username,
                    "method": "POST",
                })
                self.print_response("200 OK (Login successful)")
            else:
                self.send_json({
                    "success": False,
                    "message": "Incorrect username or password",
                    "method": "POST",
                    "hint": "Try admin / admin123",
                }, 401)
                self.print_response("401 Unauthorized")

        elif path == "/comment":
            nickname = body.get("nickname", "Anonymous")
            content = body.get("content", "")
            rating = body.get("rating", "5")
            email = body.get("email", "")
            comment = {
                "nickname": nickname,
                "content": content,
                "rating": rating,
                "email": email,
                "time": datetime.datetime.now().strftime("%m-%d %H:%M:%S"),
            }
            stored_comments.append(comment)
            self.send_json({"success": True, "message": "Comment submitted", "nickname": nickname, "content": content})
            self.print_response("200 OK")
            print(f"    Comment stored (total {len(stored_comments)})")

        elif path == "/upload":
            file_info = body.get("_file")
            if file_info:
                filename = file_info["filename"]
                file_data = file_info["data"]
                safe_name = f"{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}_{filename}"
                save_path = UPLOAD_DIR / safe_name
                with open(save_path, "wb") as f:
                    f.write(file_data)
                upload_record = {
                    "filename": filename,
                    "saved_as": safe_name,
                    "path": str(save_path),
                    "size": f"{len(file_data)} bytes",
                    "uploader": body.get("uploader", "Unknown"),
                    "description": body.get("description", ""),
                    "time": datetime.datetime.now().strftime("%m-%d %H:%M:%S"),
                }
                stored_uploads.append(upload_record)
                self.send_json({
                    "success": True,
                    "message": "File uploaded successfully",
                    "filename": filename,
                    "size": f"{len(file_data)} bytes",
                    "path": str(save_path),
                })
                self.print_response("200 OK")
                print(f"    File saved: {save_path}")
            else:
                self.send_json({"success": False, "message": "No file selected"}, 400)
                self.print_response("400 Bad Request")

        elif path == "/api/users":
            self.send_json({"resource": "users", "method": "POST", "created": body, "message": "User created (simulated)"}, 201)
            self.print_response("201 Created")

        elif path == "/api/articles":
            self.send_json({"resource": "articles", "method": "POST", "created": body, "message": "Article created (simulated)"}, 201)
            self.print_response("201 Created")

        elif path == "/api/data":
            content_type = self.headers.get("Content-Type", "")
            self.send_json({
                "received": body,
                "content_type": content_type,
                "message": "Data received",
            })
            self.print_response("200 OK")

        elif path == "/xss/store":
            nickname = body.get("nickname", "Anonymous")
            content = body.get("content", "")
            stored_xss_messages.append({"nickname": nickname, "content": content, "time": datetime.datetime.now().strftime("%H:%M:%S")})
            self.send_json({"success": True, "message": "Message submitted (Note: no filtering, stored XSS risk)"})
            self.print_response("200 OK")
            print(f"    XSS message stored (total {len(stored_xss_messages)})")

        elif path == "/api/resource":
            self.send_json({"resource": "test", "method": "POST", "data": body, "message": "POST request successful"})
            self.print_response("200 OK")

        else:
            self.send_json({"error": "Not Found", "path": path}, 404)
            self.print_response("404 Not Found")

    def do_PUT(self):
        body = self.parse_body()
        body_str = json.dumps(body, ensure_ascii=False, indent=2) if isinstance(body, dict) else str(body)
        self.print_request("PUT", body_str)

        path = urllib.parse.urlparse(self.path).path

        if path.startswith("/api/articles/"):
            article_id = path.split("/")[-1]
            self.send_json({
                "resource": "articles",
                "method": "PUT",
                "id": int(article_id),
                "updated": body,
                "message": f"Article #{article_id} updated (simulated)",
            })
            self.print_response("200 OK")
        elif path == "/api/resource":
            self.send_json({"resource": "test", "method": "PUT", "data": body, "message": "PUT request successful"})
            self.print_response("200 OK")
        else:
            self.send_json({"error": "Not Found"}, 404)
            self.print_response("404 Not Found")

    def do_DELETE(self):
        body_str = ""
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 0:
            body_str = self.rfile.read(content_length).decode("utf-8", errors="replace")
        self.print_request("DELETE", body_str)

        path = urllib.parse.urlparse(self.path).path

        if path.startswith("/api/articles/"):
            article_id = path.split("/")[-1]
            self.send_json({
                "resource": "articles",
                "method": "DELETE",
                "id": int(article_id),
                "message": f"Article #{article_id} deleted (simulated)",
            })
            self.print_response("200 OK")
        elif path == "/api/resource":
            self.send_json({"resource": "test", "method": "DELETE", "message": "DELETE request successful"})
            self.print_response("200 OK")
        else:
            self.send_json({"error": "Not Found"}, 404)
            self.print_response("404 Not Found")

    def do_PATCH(self):
        body = self.parse_body()
        body_str = json.dumps(body, ensure_ascii=False, indent=2) if isinstance(body, dict) else str(body)
        self.print_request("PATCH", body_str)
        self.send_json({"resource": "test", "method": "PATCH", "data": body, "message": "PATCH request successful"})
        self.print_response("200 OK")

    def do_OPTIONS(self):
        self.print_request("OPTIONS")
        self.send_response(204)
        self.send_header("Allow", "GET, POST, PUT, DELETE, PATCH, OPTIONS")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, PATCH, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()
        self.print_response("204 No Content")


# --- Main program ---

class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Multi-threaded HTTP server, allows multiple concurrent connections"""
    daemon_threads = True


def main():
    host = "127.0.0.1"
    port = 8080

    print_banner(host, port)

    server = ThreadedHTTPServer((host, port), RequestHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n\nServer stopped.")
        server.server_close()
        sys.exit(0)


if __name__ == "__main__":
    main()
