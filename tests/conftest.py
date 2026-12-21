import os
import tempfile

# Send every report produced during the test run to a throw-away directory.
os.environ.setdefault("DEVSECOPS_REPORTS", tempfile.mkdtemp(prefix="devsecops-test-reports-"))
