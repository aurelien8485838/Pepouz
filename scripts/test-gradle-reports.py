import importlib.util
import pathlib
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('check', pathlib.Path(__file__).with_name('check-gradle-reports.py'))
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

class Reports(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.write('gradle-version', 'Gradle 8.14.8\n')
        self.write('gradle-build-environment', 'classpath\n\\--- com.android.tools.build:gradle:8.13.2\nBUILD SUCCESSFUL')
        for name in ('debugRuntimeClasspath','releaseRuntimeClasspath'):
            self.write(name, name+' - Runtime classpath\nNo dependencies\nBUILD SUCCESSFUL')
    def write(self, name, data):
        (self.root/(name+'.txt')).write_text(data)
    def test_valid(self): check.check_reports(self.root)
    def test_runtime_module(self):
        self.write('debugRuntimeClasspath','debugRuntimeClasspath\n+--- foo:bar:1\nBUILD SUCCESSFUL')
        with self.assertRaises(ValueError): check.check_reports(self.root)
    def test_unresolved(self):
        self.write('releaseRuntimeClasspath','releaseRuntimeClasspath\nNo dependencies\nFAILED\nBUILD SUCCESSFUL')
        with self.assertRaises(ValueError): check.check_reports(self.root)
    def test_wrong_gradle(self):
        self.write('gradle-version','Gradle 8.9')
        with self.assertRaises(ValueError): check.check_reports(self.root)
    def test_wrong_agp(self):
        self.write('gradle-build-environment','com.android.tools.build:gradle:8.13.3\nBUILD SUCCESSFUL')
        with self.assertRaises(ValueError): check.check_reports(self.root)
    def test_truncated(self):
        self.write('debugRuntimeClasspath','debugRuntimeClasspath\nNo dependencies')
        with self.assertRaises(ValueError): check.check_reports(self.root)
    def test_wrong_configuration(self):
        self.write('releaseRuntimeClasspath','debugRuntimeClasspath\nNo dependencies\nBUILD SUCCESSFUL')
        with self.assertRaises(ValueError): check.check_reports(self.root)

if __name__ == '__main__': unittest.main(verbosity=2)
