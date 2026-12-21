# Making the gate go green

The demo app ships with real problems, so the first run is **DENY**. That's correct.
Fixing them one by one is the best way to show that each control works. Do each step on a branch and open a PR so
the pipeline (and the change-aware DAST) runs on every fix.

### 1. Dependencies (5 CVEs blocking/warning)
```bash
python -m devsecops depbot          # proposes + sandbox-validates patched versions
cp reports/requirements.patched.txt requirements.txt
python -m devsecops sbom && python -m devsecops baseline   # approve the new SBOM baseline
```
(In GitHub, the weekly `Dependency update bot` workflow opens this PR for you.)

### 2. SQL injection - `app/main.py` `/products/search`
Replace the string-built query with the parameterised one used by `/products/search-safe`:
```python
rows = conn.execute(
    "SELECT id, name, price FROM products WHERE hidden = 0 AND name LIKE ?", (f"%{q}%",)
).fetchall()
```
Also stop returning `str(exc)` to the client (DB error leakage).

### 3. Reflected XSS - `/greet`
```python
return f"<html><body><h1>Hello {escape(name)}!</h1></body></html>"
```

### 4. Path traversal - `/download`
```python
path = os.path.realpath(os.path.join(FILES_DIR, filename))
if not path.startswith(os.path.realpath(FILES_DIR) + os.sep) or not os.path.isfile(path):
    abort(404)
```

### 5. Weak token - `/token`
```python
import hmac, hashlib
return jsonify(token=hmac.new(app.config["SECRET_KEY"].encode(), user.encode(), hashlib.sha256).hexdigest())
```

### 6. Hard-coded secret + debug mode
```python
app.config["SECRET_KEY"] = os.environ.get("SHOPLITE_SECRET_KEY") or os.urandom(32).hex()
...
app.run(host="127.0.0.1", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
```

Run `python -m devsecops all` again. You should see `deployment decision: ALLOW ✅`, with only warnings left
(if any). On GitHub, set the `GATE_MODE` variable to `enforce`. From then on, any PR that reintroduces one of
these issues fails the pipeline and the `deploy` job never runs.

> **Note for CI:** Grype uses a live vulnerability database, so it can report advisories newer than the offline
> snapshot (for example later Werkzeug/Jinja2 fixes). Let the dependency bot run again: it bumps further, and its
> sandbox validation catches upgrades that break the app (e.g. a Werkzeug 3.x bump needs Flask 3.x too) before a
> PR is opened. Use `security/policy-exceptions.json` for a time-boxed waiver if a fix needs more work.
