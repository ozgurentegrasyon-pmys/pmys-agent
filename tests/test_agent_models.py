import hashlib
import logging
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pmys_agent.context import Context
from pmys_agent.model_manifest import ModelManifest
from pmys_agent.plugins.compliance import Plugin
from pmys_agent.transport import Transport
from pmys_agent.vendor.compliance import ai_engine


class ModelContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data = Path(self.temp.name)
        self.content = b"GGUF" + bytes(range(180))
        self.digest = hashlib.sha256(self.content).hexdigest()
        self.slot = "compliance-kvkk"
        self.raw = {"url": "/models/check.gguf", "sha256": self.digest, "size": len(self.content)}
        self.spec = ModelManifest.parse(self.slot, self.raw)
        self.ctx = Context(
            "fixture",
            Transport("http://test.invalid", "fixture"),
            self.data / "state",
            self.data / "models",
            threading.Event(),
        )

    def response(self, content, status=200, headers=None):
        response = MagicMock(status_code=status, headers=headers or {})
        response.__enter__.return_value = response
        response.iter_content.return_value = [content]
        return response

    def test_old_manifest_defaults_and_validated_overrides(self):
        self.assertEqual(
            self.spec.parameters,
            dict(
                num_ctx=4096,
                num_predict=400,
                top_k=40,
                top_p=0.95,
                temperature=0.1,
                repeat_penalty=1,
                num_threads=0,
            ),
        )
        partial = ModelManifest.parse(
            self.slot, {**self.raw, "model_id": "new-model", "parameters": {"temperature": 0.4}}
        )
        self.assertEqual(partial.model_id, "new-model")
        self.assertEqual(partial.parameters["temperature"], 0.4)
        for params in (
            {"num_ctx": True},
            {"num_ctx": 512, "num_predict": 512},
            {"num_threads": 65},
            {"temperature": float("nan")},
            {"top_k": 0.8},
            {"top_p": -1},
            {"repeat_penalty": 4},
        ):
            with self.assertRaises(ValueError):
                ModelManifest.parse(self.slot, {**self.raw, "parameters": params})

    def test_digest_cache_across_slots_and_legacy_name(self):
        with patch.object(
            self.ctx, "model_response", return_value=self.response(self.content)
        ) as request:
            path = self.ctx.get_model(self.slot, self.spec)
            self.assertEqual(path.read_bytes(), self.content)
            other = ModelManifest.parse("compliance-rekabet", self.raw)
            self.assertEqual(self.ctx.get_model(other.slot, other), path)
            self.assertEqual(request.call_count, 1)
            old = self.ctx.model_dir / (self.slot + "-" + self.digest[:16] + ".gguf")
            self.assertTrue(old.samefile(path))
            path.unlink()
            self.assertTrue(self.ctx.get_model(self.slot, self.spec).samefile(old))
            self.assertEqual(request.call_count, 1)

    def test_interrupted_download_resumes_and_corrupt_input_is_rejected(self):
        middle = 60
        replies = [
            self.response(self.content[:middle]),
            self.response(
                self.content[middle:],
                206,
                {"Content-Range": f"bytes {middle}-{len(self.content) - 1}/{len(self.content)}"},
            ),
        ]
        with patch.object(self.ctx, "model_response", side_effect=replies) as download:
            with self.assertRaises(OSError):
                self.ctx.get_model(self.slot, self.spec)
            self.assertFalse(list(self.ctx.model_dir.glob("*.gguf")))
            path = self.ctx.get_model(self.slot, self.spec)
            self.assertEqual(download.call_args.args[1], middle)
            self.assertEqual(path.read_bytes(), self.content)
        path.write_bytes(b"wrong".ljust(len(self.content), b"-"))
        with patch.object(
            self.ctx, "model_response", return_value=self.response(b"x" * len(self.content))
        ):
            with self.assertRaises(ValueError):
                self.ctx.get_model(self.slot, self.spec)
        self.assertFalse(list(self.ctx.model_dir.glob("*.part")))

    def test_cached_model_keeps_the_manifest_digest(self):
        cached = self.data / "candidate.gguf"
        cached.write_bytes(self.content)
        self.assertTrue(self.ctx.valid_model_file(cached, self.spec))
        cached.write_bytes(self.content[:-1] + b"X")
        self.assertFalse(self.ctx.valid_model_file(cached, self.spec))

    def test_incorrect_content_range_cannot_append(self):
        middle = 40
        part = self.ctx.model_dir / (self.digest + ".part")
        part.write_bytes(self.content[:middle])
        with patch.object(
            self.ctx,
            "model_response",
            return_value=self.response(
                self.content,
                206,
                {"Content-Range": f"bytes 0-{len(self.content) - 1}/{len(self.content)}"},
            ),
        ):
            with self.assertRaises(ValueError):
                self.ctx.get_model(self.slot, self.spec)
        self.assertEqual(part.read_bytes(), self.content[:middle])

    def test_redirect_protects_agent_token_and_keeps_range(self):
        redirect = self.response(b"", 302, {"Location": "https://assets.invalid/item"})
        final = self.response(self.content)
        with patch("pmys_agent.context.requests.get", side_effect=[redirect, final]) as get:
            self.assertIs(self.ctx.model_response("http://test.invalid/download", 5), final)
        first, second = get.call_args_list
        self.assertIn("Authorization", first.kwargs["headers"])
        self.assertNotIn("Authorization", second.kwargs["headers"])
        self.assertEqual(second.kwargs["headers"]["Range"], "bytes=5-")

    def test_native_runtime_and_generation_options_receive_configured_values(self):
        parameters = {
            "num_ctx": 1024,
            "num_predict": 33,
            "temperature": 0.6,
            "top_p": 0.8,
            "top_k": 15,
            "repeat_penalty": 1.2,
            "num_threads": 2,
        }
        manifest = ModelManifest.parse(self.slot, {**self.raw, "parameters": parameters})
        context = MagicMock(data_dir=self.data, logger=logging.getLogger("fixture"))
        context.get_model.return_value = self.data / "fake.gguf"
        plugin = Plugin(context)
        factory = MagicMock()
        with patch.dict(sys.modules, {"llama_cpp": factory}):
            model = plugin.load_model(manifest)
            options = factory.Llama.call_args.kwargs
            self.assertEqual(
                (options["n_ctx"], options["n_threads"], options["n_threads_batch"]), (1024, 2, 2)
            )
            model.create_completion.return_value = {"choices": [{"text": "{}"}]}
            ai_engine.run_gemma_model(model, "Synthetic specimen", "kvkk", None, parameters)
            options = model.create_completion.call_args.kwargs
            for name in ["temperature", "top_p", "top_k", "repeat_penalty"]:
                self.assertEqual(options[name], parameters[name])
            self.assertEqual(options["max_tokens"], 33)

    def test_old_file_index_remains_usable_tracks_only_inference_changes(self):
        directory = self.data / "compliance"
        directory.mkdir()
        path = self.data / "synthetic.txt"
        path.write_text("Inert QA text")
        with sqlite3.connect(directory / "files.sqlite3") as db:
            db.execute(
                "CREATE TABLE files(path TEXT PRIMARY KEY, size INTEGER, mtime INTEGER, scan_mode TEXT, module_code INTEGER)"
            )
            db.execute(
                "INSERT INTO files VALUES (?,?,?,?,?)",
                (str(path), path.stat().st_size, path.stat().st_mtime_ns, "advanced", 1),
            )
        ctx = MagicMock(data_dir=self.data)
        ctx.cancel_event = threading.Event()
        ctx.model_manifest.return_value = self.spec
        plugin = Plugin(ctx)
        plugin.local_roots = lambda: [self.data]
        plugin.save_settings({"is_active": True, "scan_mode": "advanced", "module_code": 1})
        self.assertEqual(plugin.collect()["changed_files"], [str(path)])
        with patch.object(plugin, "analyze", return_value=[]) as analysis:
            result = plugin.execute("start-scan", {"files": [str(path)]})
            self.assertTrue(result["success"])
            analysis.assert_called_once()
        self.assertEqual(plugin.collect()["changed_files"], [])
        ctx.model_manifest.return_value = ModelManifest.parse(
            self.slot, {**self.raw, "url": "/mirror"}
        )
        self.assertEqual(plugin.collect()["changed_files"], [])
        for key, value in [
            ("parameters", {"num_predict": 150}),
            ("sha256", "ab" * 32),
            ("model_id", "new-model"),
        ]:
            ctx.model_manifest.return_value = ModelManifest.parse(
                self.slot, {**self.raw, key: value}
            )
            self.assertEqual(plugin.collect()["changed_files"], [str(path)])
        plugin.save_settings({"is_active": False, "scan_mode": "advanced", "module_code": 1})
        ctx.model_manifest.reset_mock()
        self.assertEqual(plugin.collect()["changed_files"], [])
        ctx.model_manifest.assert_not_called()

    def test_small_context_uses_tokenizer_and_preserves_input(self):
        model = MagicMock()
        model.tokenize.side_effect = lambda prompt, special: list(range(len(prompt) // 3))
        params = {**self.spec.parameters, "num_ctx": 512}
        text = "z" * 2000
        chunks = list(ai_engine.fitting_chunks(text, model, "kvkk", params))
        self.assertEqual("".join(chunks), text)
        self.assertGreater(len(chunks), 1)
        self.assertTrue(
            all(
                len(model.tokenize(ai_engine.model_prompt(c, "kvkk").encode(), special=True)) < 512
                for c in chunks
            )
        )


if __name__ == "__main__":
    unittest.main()
