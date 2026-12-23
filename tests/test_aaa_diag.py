"""Temporary CI diagnostic: run whole suite, surface failures as
GitHub annotations (logs need admin). Revert to placeholder after."""
import io
import unittest


class DiagTests(unittest.TestCase):
    def test_diag(self):
        suite = unittest.TestLoader().discover("tests")
        # remove self to avoid recursion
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
        for test, tb in result.failures + result.errors:
            msg = (test.id() + " :: " + tb[-600:]).replace("\n", " | ")
            print(f"::error::{msg[:900]}", flush=True)
        self.assertTrue(result.wasSuccessful(),
                        f"{len(result.failures)} failures {len(result.errors)} errors")
