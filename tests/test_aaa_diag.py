"""Temporary CI diagnostic: re-run sibling suites and surface failures
as GitHub Actions ::error:: annotations (logs need auth to read).
Remove once Windows CI is green."""
import io
import unittest


class DiagTests(unittest.TestCase):
    def test_surface_failures_as_annotations(self):
        loader = unittest.TestLoader()
        suite = unittest.TestSuite()
        for mod in ("test_apps_startup", "test_core",
                    "test_processes", "test_wincare"):
            suite.addTests(loader.loadTestsFromName(mod))
        result = unittest.TextTestRunner(
            stream=io.StringIO(), verbosity=0).run(suite)
        for test, tb in result.failures + result.errors:
            last = [ln for ln in tb.strip().splitlines() if ln.strip()]
            msg = " | ".join(last[-3:])[:900]
            print(f"::error title=DIAG {test}::{msg}", flush=True)
        print(f"::notice title=DIAG summary::ran={result.testsRun} "
              f"failures={len(result.failures)} errors={len(result.errors)} "
              f"skipped={len(result.skipped)}", flush=True)
