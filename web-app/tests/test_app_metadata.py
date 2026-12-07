import asyncio
import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from app import app_metadata, main
from scripts import pipeline_metadata
from starlette.requests import Request


class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.metadata = {
            "commit": "a" * 40, "build_id": "42", "build_number": "20261203.1",
            "build_url": "https://dev.azure.com/org/project/_build/results?buildId=42",
            "deployment_key": "b" * 32, "built_at": "2026-12-03T15:00:00+00:00",
        }

    def test_central_time_handles_dst_and_invalid_timestamps(self):
        self.assertEqual(app_metadata.central_time("2026-01-15T18:00:00+00:00"), "01/15/2026 12:00:00 PM CST")
        self.assertEqual(app_metadata.central_time("2026-07-15T18:00:00+00:00"), "07/15/2026 01:00:00 PM CDT")
        self.assertEqual(app_metadata.central_time("2026-03-08T08:00:00Z"), "03/08/2026 03:00:00 AM CDT")
        for value in (None, "bad", "2026-12-03T15:00:00", [], 123):
            self.assertEqual(app_metadata.central_time(value), "Not recorded")

    def test_deployment_receipt_must_match_current_package(self):
        receipt_path = self.root / f"identity-deployment-{self.metadata['deployment_key']}.json"
        with patch.object(app_metadata, "DEPLOYMENT_DIR", self.root):
            self.assertEqual(app_metadata.footer_metadata(self.metadata, None)["deployed"], "Not recorded")
            receipt = dict(self.metadata, deployed_at="2026-12-03T16:05:00+00:00")
            receipt_path.write_text(json.dumps(receipt))
            footer = app_metadata.footer_metadata(self.metadata, None)
            self.assertEqual(footer["code"], "a" * 12)
            self.assertEqual(footer["deployed"], "12/03/2026 10:05:00 AM CST")
            for field in ("commit", "build_id", "deployment_key"):
                receipt_path.write_text(json.dumps(dict(receipt, **{field: "wrong"})))
                self.assertEqual(app_metadata.footer_metadata(self.metadata, None)["deployed"], "Not recorded")
            receipt_path.write_text("{")
            self.assertEqual(app_metadata.footer_metadata(self.metadata, None)["deployed"], "Not recorded")

    def test_local_and_malformed_metadata(self):
        with patch.object(app_metadata, "BASE_DIR", self.root):
            self.assertEqual(app_metadata.load_build_metadata(), {})
            (self.root / ".git").mkdir()
            with patch.object(app_metadata.subprocess, "check_output", return_value="c" * 40):
                self.assertEqual(app_metadata.load_build_metadata()["commit"], "c" * 40)
            (self.root / "build_metadata.json").write_text(json.dumps(self.metadata))
            self.assertEqual(app_metadata.load_build_metadata(), self.metadata)
        self.assertEqual(app_metadata.footer_metadata({}, None)["build"], "Local")
        self.assertIsNone(app_metadata.footer_metadata({"build_url": "javascript:alert(1)"}, None)["build_url"])

    def test_lifespan_records_a_new_utc_timestamp_each_worker_initialization(self):
        async def check():
            with patch.object(main, "load_build_metadata", return_value=self.metadata), \
                 patch.object(main, "datetime") as clock:
                # Fixed UTC values avoid dependence on Windows clock resolution.
                clock.now.side_effect = [
                    datetime(2026, 12, 3, 17, tzinfo=timezone.utc),
                    datetime(2026, 12, 3, 18, tzinfo=timezone.utc),
                ]
                async with main.lifespan(main.app):
                    first = main.app.state.started_at
                    self.assertEqual(first.tzinfo, timezone.utc)
                    self.assertEqual(main.app.state.build_metadata, self.metadata)
                    self.assertIs(main.app.state.started_at, first)
                async with main.lifespan(main.app):
                    self.assertGreater(main.app.state.started_at, first)
        asyncio.run(check())

    def test_footer_renders_link_and_separate_timestamps(self):
        with patch.object(main.app.state, "build_metadata", self.metadata, create=True), \
             patch.object(main.app.state, "started_at", datetime(2026, 12, 3, 17, tzinfo=timezone.utc), create=True):
            request = Request({"type": "http", "method": "GET", "path": "/", "headers": []})
            html = main.render_page(request).body.decode()
        self.assertIn('href="' + self.metadata["build_url"] + '"', html)
        self.assertIn("Code: " + "a" * 12, html)
        self.assertIn("Deployed: Not recorded", html)
        self.assertIn("App Started: 12/03/2026 11:00:00 AM CST", html)
        self.assertNotIn("Last app startup", html)

    def test_vip_titles_configuration_validation(self):
        for value in ("[]", '{}', '"President"', '[""]', '["  "]', '[1]', '[null]', '[true]', '["President", ""]', 'bad'):
            with self.subTest(value=value), patch.dict(os.environ, {"IDENTITY_VIP_TITLES": value}):
                with self.assertRaises(ValueError):
                    main.get_vip_titles()
        with patch.dict(os.environ, {"IDENTITY_VIP_TITLES": '["President", " Dean "]'}):
            self.assertEqual(main.get_vip_titles(), ["President", " Dean "])
            self.assertTrue(main.check_vip("Associate Dean")["is_vip"])

    def test_ci_packages_build_provenance_without_deployment_time(self):
        output = self.root / "webapp.zip"
        def archive_command(*args, **kwargs):
            with zipfile.ZipFile(output, "w") as archive:
                archive.writestr("main.py", "from app.main import app\n")
                archive.writestr("app/main.py", "# application")
                archive.writestr("requirements.txt", "fastapi\nuvicorn[standard]\n")
                archive.writestr(".deployment", "[config]\nSCM_DO_BUILD_DURING_DEPLOYMENT=true\n")
        env = {
            "BUILD_SOURCEVERSION": "a" * 40, "BUILD_BUILDID": "42",
            "BUILD_BUILDNUMBER": "20261203.1", "SYSTEM_COLLECTIONURI": "https://dev.azure.com/org/",
            "SYSTEM_TEAMPROJECT": "User Account Manager",
        }
        with patch.dict(os.environ, env), \
             patch.object(pipeline_metadata.subprocess, "check_output", return_value="a" * 40), \
             patch.object(pipeline_metadata.subprocess, "run", side_effect=archive_command):
            pipeline_metadata.package(output)
        with zipfile.ZipFile(output) as archive:
            metadata = json.loads(archive.read("build_metadata.json"))
        self.assertEqual(metadata["commit"], "a" * 40)
        self.assertEqual(metadata["build_number"], "20261203.1")
        self.assertIn("User%20Account%20Manager/_build/results?buildId=42", metadata["build_url"])
        self.assertNotIn("deployed_at", metadata)
        self.assertIsNotNone(datetime.fromisoformat(metadata["built_at"]).tzinfo)

    def test_real_git_archive_preserves_runtime_requirements_and_metadata(self):
        repo_root = Path(__file__).resolve().parents[1]
        temp_repo = self.root / "repo"
        (temp_repo / "app").mkdir(parents=True)
        for rel in ("main.py", "app/main.py", "requirements.txt", ".deployment"):
            (temp_repo / rel).write_bytes((repo_root / rel).read_bytes())
        subprocess.run(["git", "init"], cwd=temp_repo, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["git", "add", "."], cwd=temp_repo, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "test"],
            cwd=temp_repo, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=temp_repo, text=True).strip()
        expected = (repo_root / "requirements.txt").read_bytes()
        output = self.root / "webapp.zip"
        env = {
            "BUILD_SOURCEVERSION": commit, "BUILD_BUILDID": "42",
            "BUILD_BUILDNUMBER": "test-build", "SYSTEM_COLLECTIONURI": "https://dev.azure.com/org/",
            "SYSTEM_TEAMPROJECT": "project",
        }
        orig_cwd = Path.cwd()
        os.chdir(temp_repo)
        self.addCleanup(os.chdir, orig_cwd)
        with patch.dict(os.environ, env):
            pipeline_metadata.package(output)
        with zipfile.ZipFile(output) as archive:
            self.assertIsNone(archive.testzip())
            self.assertIn("main.py", archive.namelist())
            self.assertIn("app/main.py", archive.namelist())
            self.assertEqual(archive.read("requirements.txt").splitlines(), expected.splitlines())
            self.assertIn(b"uvicorn[standard]", expected)
            self.assertIn(b"SCM_DO_BUILD_DURING_DEPLOYMENT=true", archive.read(".deployment"))
            self.assertEqual(json.loads(archive.read("build_metadata.json"))["commit"], commit)

    def test_package_rejects_missing_build_inputs(self):
        output = self.root / "invalid.zip"
        for files in (
            {"main.py": "", "app/main.py": "", "nested/requirements.txt": "uvicorn"},
            {"main.py": "", "app/main.py": "", "requirements.txt": "fastapi", ".deployment": "SCM_DO_BUILD_DURING_DEPLOYMENT=true"},
            {"main.py": "", "app/main.py": "", "requirements.txt": "uvicorn", ".deployment": "SCM_DO_BUILD_DURING_DEPLOYMENT=false"},
            {"app/main.py": "", "requirements.txt": "uvicorn", ".deployment": "SCM_DO_BUILD_DURING_DEPLOYMENT=true"},
        ):
            def archive_command(*args, **kwargs):
                with zipfile.ZipFile(output, "w") as archive:
                    for name, content in files.items():
                        archive.writestr(name, content)
            env = {
                "BUILD_SOURCEVERSION": "a" * 40, "BUILD_BUILDID": "42",
                "BUILD_BUILDNUMBER": "test-build", "SYSTEM_COLLECTIONURI": "https://dev.azure.com/org/",
                "SYSTEM_TEAMPROJECT": "project",
            }
            with self.subTest(files=files), patch.dict(os.environ, env), \
                 patch.object(pipeline_metadata.subprocess, "check_output", return_value="a" * 40), \
                 patch.object(pipeline_metadata.subprocess, "run", side_effect=archive_command):
                with self.assertRaises(ValueError):
                    pipeline_metadata.package(output)

    def test_pipeline_uses_only_the_original_zip_deployment(self):
        root = Path(__file__).resolve().parents[1]
        pipeline = (root / "azure-pipelines.example.yml").read_text()
        self.assertEqual(pipeline.count("az webapp deploy"), 1)
        self.assertIn('--src-path "$(Build.ArtifactStagingDirectory)/webapp.zip"', pipeline)
        self.assertIn("--type zip", pipeline)
        self.assertNotIn("--type static", pipeline)
        self.assertNotIn("pipeline_metadata.py deploy", pipeline)
        self.assertFalse(hasattr(pipeline_metadata, "deploy"))


if __name__ == "__main__":
    unittest.main()
