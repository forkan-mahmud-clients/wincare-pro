"""Temporary CI diagnostic: surface every test failure as a GitHub
annotation (job logs need admin). Runs first alphabetically and
patches TextTestResult so failures in BOTH the inner suite run and
the outer discover run are annotated. Revert to placeholder after."""
import io
import unittest


def _annotate(kind, test, err):
    tb = "".join(__import__("traceback").format_exception(*err))
    msg = (f"{kind} {test.id()} :: " + tb[-700:]).replace("\n", " | ")
    print(f"::error::{msg[:950]}", flush=True)


class DiagTests(unittest.TestCase):
    def test_diag(self):
        orig_failure = unittest.TextTestResult.addFailure
        orig_error = unittest.TextTestResult.addError

        def add_failure(self, test, err):
            _annotate("FAIL", test, err)
            return orig_failure(self, test, err)

        def add_error(self, test, err):
            _annotate("ERROR", test, err)
            return orig_error(self, test, err)

        unittest.TextTestResult.addFailure = add_failure
        unittest.TextTestResult.addError = add_error

        suite = unittest.TestLoader().discover("tests")

        def strip(s):
            out = unittest.TestSuite()
            for t in s:
                if isinstance(t, unittest.TestSuite):
                    out.addTests(strip(t))
                elif "test_aaa_diag" not in t.id():
                    out.addTest(t)
            return out

        buf = io.StringIO()
        result = unittest.TextTestRunner(stream=buf, verbosity=1).run(strip(suite))
        print(f"::notice::diag inner run: {result.testsRun} tests, "
              f"{len(result.failures)} failures, {len(result.errors)} errors",
              flush=True)
        self.assertTrue(result.wasSuccessful(),
                        f"{len(result.failures)} failures {len(result.errors)} errors")
