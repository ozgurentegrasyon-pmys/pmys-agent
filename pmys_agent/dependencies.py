import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path


MODULES = ("ai", "policy", "aeks", "compliance")


class Dependencies:
    def __init__(self, state, logger, enabled=True):
        self.state = state
        self.logger = logger
        self.enabled = enabled
        self.root = Path(__file__).parent / "vendor"

    def cpu_features(self):
        path = Path("/proc/cpuinfo")
        if not path.exists():
            return set()
        for line in path.read_text().splitlines():
            if line.startswith(("flags", "Features")):
                return set(line.split(":", 1)[1].split())
        return set()

    def native_runtime_valid(self):
        probe = "import llama_cpp; from pathlib import Path; print(llama_cpp.llama_print_system_info().decode()); print('PMYS_BLAS=' + str(int(any((Path(llama_cpp.__file__).parent / 'lib').glob('*ggml-blas*')))))"
        process = subprocess.run(
            [sys.executable, "-c", probe], capture_output=True, text=True, timeout=30, check=False
        )
        if process.returncode:
            return False
        if "PMYS_BLAS=1" not in process.stdout:
            return False
        if "avx2" in self.cpu_features():
            return bool(re.search(r"AVX2\s*=\s*1", process.stdout))
        return True

    def ensure(self, module):
        if module not in MODULES:
            raise ValueError("Unknown module")
        if not self.enabled:
            return
        directory = self.root / module
        requirements = directory / "requirements.txt"
        native = directory / "native-packages.json"
        data = requirements.read_bytes() + (native.read_bytes() if native.exists() else b"")
        constraints = sorted(self.root.glob("*/requirements.txt"))
        core = self.root.parent.parent / "requirements.txt"
        if core.is_file():
            constraints.append(core)
        data += b"".join(path.read_bytes() for path in constraints)
        hardware = ",".join(sorted(self.cpu_features() & {"avx", "avx2", "fma", "f16c", "asimd"}))
        fingerprint = hashlib.sha256(
            data + b"native-llama-v2" + hardware.encode() + sys.version.encode()
        ).hexdigest()
        key = "dependencies:" + module
        runtime_valid = module != "compliance" or self.native_runtime_valid()
        if self.state.get(key) == fingerprint and runtime_valid:
            return
        if sys.prefix == sys.base_prefix:
            raise RuntimeError("Module dependencies require the PMYS virtual environment")
        if native.exists() and sys.platform.startswith("linux"):
            packages = json.loads(native.read_text(encoding="utf-8"))
            if packages:
                environment = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
                self.run(["apt-get", "update", "-qq"], environment)
                self.run(
                    ["apt-get", "install", "-y", "--no-install-recommends", *packages], environment
                )
        environment = os.environ.copy()
        environment.setdefault("CMAKE_BUILD_PARALLEL_LEVEL", "1")
        command = [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "-r",
            str(requirements),
        ]
        for constraint in constraints:
            command.extend(["-c", str(constraint)])
        self.run(command, environment)
        if module == "compliance":
            requirement = next(
                line.strip()
                for line in requirements.read_text().splitlines()
                if line.startswith("llama-cpp-python==")
            )
            features = self.cpu_features()
            arguments = ["-DGGML_NATIVE=ON", "-DGGML_BLAS=ON", "-DGGML_BLAS_VENDOR=OpenBLAS"]
            for feature in ("avx", "avx2", "fma", "f16c"):
                arguments.append(
                    "-DGGML_" + feature.upper() + ("=ON" if feature in features else "=OFF")
                )
            environment["CMAKE_ARGS"] = " ".join(arguments)
            if not self.native_runtime_valid():
                self.logger.info("Building the model runtime for this device CPU")
                self.run(
                    [
                        sys.executable,
                        "-m",
                        "pip",
                        "install",
                        "--force-reinstall",
                        "--no-binary=llama-cpp-python",
                        "--no-cache-dir",
                        "--no-deps",
                        "--disable-pip-version-check",
                        requirement,
                    ],
                    environment,
                )
            if not self.native_runtime_valid():
                raise RuntimeError(
                    "The model runtime does not provide the CPU acceleration available on this device"
                )
            self.run(
                [
                    sys.executable,
                    "-c",
                    "import spacy, llama_cpp, fitz, docx; spacy.load('en_core_web_sm')",
                ],
                environment,
            )
        self.state.put(key, fingerprint)

    def run(self, command, environment):
        result = subprocess.run(
            command, env=environment, capture_output=True, text=True, timeout=1800, check=False
        )
        if result.returncode:
            self.logger.error("Dependency installation failed: %s", result.stderr[-1500:])
            raise RuntimeError("Module dependency installation failed")
