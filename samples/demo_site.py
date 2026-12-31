import time

from flask import Flask, request

app = Flask(__name__)

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>Demo shop</title>
<style>body{font-family:system-ui;margin:60px;max-width:640px}code{background:#eee;padding:2px 5px}</style></head>
<body><h1>Demo shop</h1><p>This small site sits behind the monitor in every sample.</p>
<form action="/search"><input name="q" placeholder="Search products"><button>Search</button></form>
<form action="/login" method="post"><input name="user" placeholder="user"><input name="pass" type="password" placeholder="password"><button>Sign in</button></form>
<p><a href="/boom">a page that fails</a> &middot; <a href="/slow">a page that hangs</a></p>
</body></html>"""


@app.route("/")
def home():
    return PAGE


@app.route("/search")
def search():
    query = request.args.get("q", "")
    return "<h1>Results for %s</h1><p>3 products found.</p>" % (query.replace("<", "&lt;"))


@app.route("/login", methods=["POST", "GET"])
def login():
    return "<h1>Signed in</h1><p>welcome</p>"


@app.route("/boom")
def boom():
    return "<h1>Internal error</h1>", 500


@app.route("/slow")
def slow():
    time.sleep(3)
    return "late"


@app.route("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=9000, threaded=True)
