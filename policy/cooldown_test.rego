package sota.cooldown_test

import data.sota.cooldown
import rego.v1

now := time.parse_rfc3339_ns("2026-12-26T19:00:00Z")

sha_linux := "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5"

sha_macos := "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8"

sha_py := "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1"

python_pin_versions := {
	"alembic": "1.20.1",
	"dbos": "3.9.0",
	"hypothesis": "6.177.1",
	"inspect-ai": "0.3.298",
	"mcp": "2.4.0",
	"mlflow-skinny": "3.18.1",
	"openai": "3.72.0",
	"opentelemetry-api": "1.46.2",
	"opentelemetry-sdk": "1.46.2",
	"pydantic-ai-slim": "2.83.0",
	"pytest": "9.2.0",
	"pytest-xdist": "3.9.0",
	"ruff": "0.17.8",
	"sqlalchemy": "2.1.10",
	"ty": "1.5.0",
	"zensical": "0.1.7",
}

tool_asset_api(repo, idx) := sprintf("https://api.github.com/repos/%s/releases/assets/%d", [repo, idx])

# Static compile-time fixture so unit tests spend zero runtime CPU rebuilding lockfiles under `opa test -v`.
base := {"advisory_records": {}, "manifest": {"layers": {"L0": {"pins": {"age": "1.4.0", "fnox": "1.54.0", "just": "1.59.0", "mise": "2026.12.10", "prek": "0.6.1", "uv": "0.14.0", "yq": "4.55.1"}}, "L3_L4": {"pins": {"dbos": "3.9.0", "pydantic_ai_slim": "2.83.0"}}, "L5": {"pins": {"mcp": "2.4.0"}}, "L7": {"pins": {"actionlint": "1.7.12", "ast_grep": "0.51.4", "gitleaks": "8.30.1", "opa": "1.23.3", "osv_scanner": "2.8.0", "quint": "0.35.0", "ruff": "0.17.8", "syft": "1.58.0", "trivy": "0.77.0", "ty": "1.5.0", "zizmor": "1.33.1"}}, "L8": {"pins": {"hypothesis": "6.177.1", "inspect_ai": "0.3.298", "openai": "3.72.0", "pytest": "9.2.0", "pytest_xdist": "3.9.0"}}, "L9": {"grafana_security_patch_exemption": {"cooldown_complete_utc": "2026-12-29T14:37:00Z", "cves_fixed": ["CVE-2026-110329"], "published_utc": "2026-12-22T14:37:00Z", "version": "13.4.1"}, "pins": {"alembic": "1.20.1", "grafana": "13.4.1", "mlflow": "3.18.1", "mlflow_skinny": "3.18.1", "opentelemetry_api": "1.46.2", "opentelemetry_sdk": "1.46.2", "otel_collector": "0.167.0", "sqlalchemy": "2.1.10", "zensical": "0.1.7"}}}, "lockfile_cooldown_days": 7}, "mise": {"tools": {"actionlint": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz", "url_api": "https://api.github.com/repos/rhysd/actionlint/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_darwin_arm64.tar.gz", "url_api": "https://api.github.com/repos/rhysd/actionlint/releases/assets/1002"}, "version": "1.7.12"}], "age": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-amd64.tar.gz", "url_api": "https://api.github.com/repos/FiloSottile/age/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-darwin-arm64.tar.gz", "url_api": "https://api.github.com/repos/FiloSottile/age/releases/assets/1002"}, "version": "1.4.0"}], "ast-grep": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/ast-grep/ast-grep/releases/download/0.51.4/app-x86_64-unknown-linux-gnu.zip", "url_api": "https://api.github.com/repos/ast-grep/ast-grep/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/ast-grep/ast-grep/releases/download/0.51.4/app-aarch64-apple-darwin.zip", "url_api": "https://api.github.com/repos/ast-grep/ast-grep/releases/assets/1002"}, "version": "0.51.4"}], "fnox": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/jdx/fnox/releases/download/v1.54.0/fnox-x86_64-unknown-linux-gnu.tar.gz"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/jdx/fnox/releases/download/v1.54.0/fnox-aarch64-apple-darwin.tar.gz"}, "version": "1.54.0"}], "github:quint-co/quint": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/quint-co/quint/releases/download/v0.35.0/quint-linux-amd64", "url_api": "https://api.github.com/repos/quint-co/quint/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/quint-co/quint/releases/download/v0.35.0/quint-macos-arm64", "url_api": "https://api.github.com/repos/quint-co/quint/releases/assets/1002"}, "version": "0.35.0"}], "gitleaks": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz", "url_api": "https://api.github.com/repos/gitleaks/gitleaks/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz", "url_api": "https://api.github.com/repos/gitleaks/gitleaks/releases/assets/1002"}, "version": "8.30.1"}], "just": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/casey/just/releases/download/1.59.0/just-1.59.0-x86_64-unknown-linux-musl.tar.gz", "url_api": "https://api.github.com/repos/casey/just/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/casey/just/releases/download/1.59.0/just-1.59.0-aarch64-apple-darwin.tar.gz", "url_api": "https://api.github.com/repos/casey/just/releases/assets/1002"}, "version": "1.59.0"}], "opa": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_amd64_static", "url_api": "https://api.github.com/repos/open-policy-agent/opa/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_darwin_arm64_static", "url_api": "https://api.github.com/repos/open-policy-agent/opa/releases/assets/1002"}, "version": "1.23.3"}], "osv-scanner": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_linux_amd64", "url_api": "https://api.github.com/repos/google/osv-scanner/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/google/osv-scanner/releases/download/v2.8.0/osv-scanner_darwin_arm64", "url_api": "https://api.github.com/repos/google/osv-scanner/releases/assets/1002"}, "version": "2.8.0"}], "prek": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/j178/prek/releases/download/v0.6.1/prek-x86_64-unknown-linux-gnu.tar.gz", "url_api": "https://api.github.com/repos/j178/prek/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/j178/prek/releases/download/v0.6.1/prek-aarch64-apple-darwin.tar.gz", "url_api": "https://api.github.com/repos/j178/prek/releases/assets/1002"}, "version": "0.6.1"}], "python": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.13.18+20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/astral-sh/python-build-standalone/releases/download/20261215/cpython-3.13.18+20261215-aarch64-apple-darwin-install_only_stripped.tar.gz"}, "version": "3.13.18"}], "ruff": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/astral-sh/ruff/releases/download/0.17.8/ruff-x86_64-unknown-linux-gnu.tar.gz", "url_api": "https://api.github.com/repos/astral-sh/ruff/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/astral-sh/ruff/releases/download/0.17.8/ruff-aarch64-apple-darwin.tar.gz", "url_api": "https://api.github.com/repos/astral-sh/ruff/releases/assets/1002"}, "version": "0.17.8"}], "syft": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz", "url_api": "https://api.github.com/repos/anchore/syft/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_darwin_arm64.tar.gz", "url_api": "https://api.github.com/repos/anchore/syft/releases/assets/1002"}, "version": "1.58.0"}], "trivy": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz", "url_api": "https://api.github.com/repos/aquasecurity/trivy/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_macOS-ARM64.tar.gz", "url_api": "https://api.github.com/repos/aquasecurity/trivy/releases/assets/1002"}, "version": "0.77.0"}], "ty": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/astral-sh/ty/releases/download/1.5.0/ty-x86_64-unknown-linux-gnu.tar.gz", "url_api": "https://api.github.com/repos/astral-sh/ty/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/astral-sh/ty/releases/download/1.5.0/ty-aarch64-apple-darwin.tar.gz", "url_api": "https://api.github.com/repos/astral-sh/ty/releases/assets/1002"}, "version": "1.5.0"}], "uv": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/astral-sh/uv/releases/download/0.14.0/uv-x86_64-unknown-linux-gnu.tar.gz", "url_api": "https://api.github.com/repos/astral-sh/uv/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/astral-sh/uv/releases/download/0.14.0/uv-aarch64-apple-darwin.tar.gz", "url_api": "https://api.github.com/repos/astral-sh/uv/releases/assets/1002"}, "version": "0.14.0"}], "yq": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/mikefarah/yq/releases/download/v4.55.1/yq_linux_amd64", "url_api": "https://api.github.com/repos/mikefarah/yq/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/mikefarah/yq/releases/download/v4.55.1/yq_darwin_arm64", "url_api": "https://api.github.com/repos/mikefarah/yq/releases/assets/1002"}, "version": "4.55.1"}], "zizmor": [{"platforms.linux-x64": {"checksum": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "url": "https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz", "url_api": "https://api.github.com/repos/zizmorcore/zizmor/releases/assets/1001"}, "platforms.macos-arm64": {"checksum": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "url": "https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-aarch64-apple-darwin.tar.gz", "url_api": "https://api.github.com/repos/zizmorcore/zizmor/releases/assets/1002"}, "version": "1.33.1"}]}}, "pyproject": {"dependency-groups": {"agents": ["dbos\u003e=3.9.0", "mcp\u003e=2.4.0", "opentelemetry-api\u003e=1.46.2", "opentelemetry-sdk\u003e=1.46.2", "pydantic-ai-slim[openai]\u003e=2.83.0"], "dev": ["hypothesis\u003e=6.177.1", "packaging\u003e=26.4", "pydantic\u003e=2.14.4", "pytest\u003e=9.2.0", "pytest-xdist\u003e=3.9.0", "pyyaml\u003e=6.0.5", "ruff\u003e=0.17.8", "tomli\u003e=2.5.0", "ty\u003e=1.5.0", "zensical\u003e=0.1.7"], "evals": ["alembic\u003e=1.20.1", "inspect-ai\u003e=0.3.298", "mlflow-skinny\u003e=3.18.1", "openai\u003e=3.72.0,\u003c4", "sqlalchemy\u003e=2.1.10"]}, "project": {"dependencies": [], "name": "sota-harness"}}, "tracked_files": [".github/workflows/ci.yml", "UPSTREAM_MANIFEST.toml", "mise.lock", "mise.toml", "policy/cooldown.rego", "pyproject.toml", "uv.lock"], "uv": {"options": {"exclude-newer-span": "P7D"}, "package": [{"dev-dependencies": {"agents": [{"name": "dbos"}, {"name": "mcp"}, {"name": "opentelemetry-api"}, {"name": "opentelemetry-sdk"}, {"extra": ["openai"], "name": "pydantic-ai-slim"}], "dev": [{"name": "hypothesis"}, {"name": "packaging"}, {"name": "pydantic"}, {"name": "pytest"}, {"name": "pytest-xdist"}, {"name": "pyyaml"}, {"name": "ruff"}, {"name": "tomli"}, {"name": "ty"}, {"name": "zensical"}], "evals": [{"name": "alembic"}, {"name": "inspect-ai"}, {"name": "mlflow-skinny"}, {"name": "openai"}, {"name": "sqlalchemy"}]}, "metadata": {"requires-dev": {"agents": [{"name": "dbos", "specifier": "\u003e=3.9.0"}, {"name": "mcp", "specifier": "\u003e=2.4.0"}, {"name": "opentelemetry-api", "specifier": "\u003e=1.46.2"}, {"name": "opentelemetry-sdk", "specifier": "\u003e=1.46.2"}, {"extras": ["openai"], "name": "pydantic-ai-slim", "specifier": "\u003e=2.83.0"}], "dev": [{"name": "hypothesis", "specifier": "\u003e=6.177.1"}, {"name": "packaging", "specifier": "\u003e=26.4"}, {"name": "pydantic", "specifier": "\u003e=2.14.4"}, {"name": "pytest", "specifier": "\u003e=9.2.0"}, {"name": "pytest-xdist", "specifier": "\u003e=3.9.0"}, {"name": "pyyaml", "specifier": "\u003e=6.0.5"}, {"name": "ruff", "specifier": "\u003e=0.17.8"}, {"name": "tomli", "specifier": "\u003e=2.5.0"}, {"name": "ty", "specifier": "\u003e=1.5.0"}, {"name": "zensical", "specifier": "\u003e=0.1.7"}], "evals": [{"name": "alembic", "specifier": "\u003e=1.20.1"}, {"name": "inspect-ai", "specifier": "\u003e=0.3.298"}, {"name": "mlflow-skinny", "specifier": "\u003e=3.18.1"}, {"name": "openai", "specifier": "\u003e=3.72.0,\u003c4"}, {"name": "sqlalchemy", "specifier": "\u003e=2.1.10"}]}}, "name": "sota-harness", "source": {"virtual": "."}, "version": "1.0.0"}, {"name": "alembic", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/alembic-1.20.1.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "1.20.1", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/alembic-1.20.1-py3-none-any.whl"}]}, {"dependencies": [{"extra": ["binary"], "name": "psycopg"}], "name": "dbos", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/dbos-3.9.0.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "3.9.0", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/dbos-3.9.0-py3-none-any.whl"}]}, {"name": "hypothesis", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/hypothesis-6.177.1.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "6.177.1", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/hypothesis-6.177.1-py3-none-any.whl"}]}, {"name": "inspect-ai", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/inspect_ai-0.3.298.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "0.3.298", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/inspect_ai-0.3.298-py3-none-any.whl"}]}, {"name": "mcp", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/mcp-2.4.0.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "2.4.0", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/mcp-2.4.0-py3-none-any.whl"}]}, {"name": "mlflow-skinny", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/mlflow_skinny-3.18.1.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "3.18.1", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/mlflow_skinny-3.18.1-py3-none-any.whl"}]}, {"name": "openai", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/openai-3.72.0.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "3.72.0", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/openai-3.72.0-py3-none-any.whl"}]}, {"name": "opentelemetry-api", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/opentelemetry_api-1.46.2.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "1.46.2", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/opentelemetry_api-1.46.2-py3-none-any.whl"}]}, {"name": "opentelemetry-sdk", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/opentelemetry_sdk-1.46.2.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "1.46.2", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/opentelemetry_sdk-1.46.2-py3-none-any.whl"}]}, {"name": "packaging", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/packaging-26.4.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "26.4", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/packaging-26.4-py3-none-any.whl"}]}, {"name": "psycopg", "optional-dependencies": {"binary": [{"name": "psycopg-binary"}]}, "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/psycopg-3.3.10.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "3.3.10", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/psycopg-3.3.10-py3-none-any.whl"}]}, {"name": "psycopg-binary", "source": {"registry": "https://pypi.org/simple"}, "version": "3.3.10", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/psycopg_binary-3.3.10-py3-none-any.whl"}]}, {"name": "pydantic", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/pydantic-2.14.4.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "2.14.4", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/pydantic-2.14.4-py3-none-any.whl"}]}, {"name": "pydantic-ai-slim", "optional-dependencies": {"openai": [{"name": "openai"}]}, "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/pydantic_ai_slim-2.83.0.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "2.83.0", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/pydantic_ai_slim-2.83.0-py3-none-any.whl"}]}, {"name": "pytest", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/pytest-9.2.0.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "9.2.0", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/pytest-9.2.0-py3-none-any.whl"}]}, {"name": "pytest-xdist", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/pytest_xdist-3.9.0.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "3.9.0", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/pytest_xdist-3.9.0-py3-none-any.whl"}]}, {"name": "pyyaml", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/pyyaml-6.0.5.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "6.0.5", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/pyyaml-6.0.5-py3-none-any.whl"}]}, {"name": "ruff", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/ruff-0.17.8.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "0.17.8", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/ruff-0.17.8-py3-none-any.whl"}]}, {"name": "sqlalchemy", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/sqlalchemy-2.1.10.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "2.1.10", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/sqlalchemy-2.1.10-py3-none-any.whl"}]}, {"name": "tomli", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/tomli-2.5.0.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "2.5.0", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/tomli-2.5.0-py3-none-any.whl"}]}, {"name": "ty", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/ty-1.5.0.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "1.5.0", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/ty-1.5.0-py3-none-any.whl"}]}, {"name": "zensical", "sdist": {"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/zensical-0.1.7.tar.gz"}, "source": {"registry": "https://pypi.org/simple"}, "version": "0.1.7", "wheels": [{"hash": "sha256:41c0860f28eee5dcc32c1e22d451008eb8280872dad5f938360a252021e52fd1", "upload-time": "2026-12-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/aa/bb/zensical-0.1.7-py3-none-any.whl"}]}]}}

# Static O(1) GitHub release mock map keyed by exact request URL (zero runtime comprehension work per http.send).
mock_releases := {"https://api.github.com/repos/FiloSottile/age/releases/tags/v1.4.0": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "age-v1.4.0-linux-amd64.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/FiloSottile/age/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "age-v1.4.0-darwin-arm64.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/FiloSottile/age/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v1.4.0"}, "https://api.github.com/repos/anchore/syft/releases/tags/v1.58.0": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "syft_1.58.0_linux_amd64.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/anchore/syft/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "syft_1.58.0_darwin_arm64.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/anchore/syft/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v1.58.0"}, "https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.77.0": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "trivy_0.77.0_Linux-64bit.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/aquasecurity/trivy/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "trivy_0.77.0_macOS-ARM64.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/aquasecurity/trivy/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v0.77.0"}, "https://api.github.com/repos/ast-grep/ast-grep/releases/tags/0.51.4": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "app-x86_64-unknown-linux-gnu.zip", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/ast-grep/ast-grep/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "app-aarch64-apple-darwin.zip", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/ast-grep/ast-grep/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "0.51.4"}, "https://api.github.com/repos/astral-sh/python-build-standalone/releases/tags/20261215": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "cpython-3.13.18+20261215-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/astral-sh/python-build-standalone/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "cpython-3.13.18+20261215-aarch64-apple-darwin-install_only_stripped.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/astral-sh/python-build-standalone/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "20261215"}, "https://api.github.com/repos/astral-sh/ruff/releases/tags/0.17.8": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "ruff-x86_64-unknown-linux-gnu.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/astral-sh/ruff/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "ruff-aarch64-apple-darwin.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/astral-sh/ruff/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "0.17.8"}, "https://api.github.com/repos/astral-sh/ty/releases/tags/1.5.0": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "ty-x86_64-unknown-linux-gnu.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/astral-sh/ty/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "ty-aarch64-apple-darwin.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/astral-sh/ty/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "1.5.0"}, "https://api.github.com/repos/astral-sh/uv/releases/tags/0.14.0": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "uv-x86_64-unknown-linux-gnu.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/astral-sh/uv/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "uv-aarch64-apple-darwin.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/astral-sh/uv/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "0.14.0"}, "https://api.github.com/repos/casey/just/releases/tags/1.59.0": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "just-1.59.0-x86_64-unknown-linux-musl.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/casey/just/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "just-1.59.0-aarch64-apple-darwin.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/casey/just/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "1.59.0"}, "https://api.github.com/repos/gitleaks/gitleaks/releases/tags/v8.30.1": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "gitleaks_8.30.1_linux_x64.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/gitleaks/gitleaks/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "gitleaks_8.30.1_darwin_arm64.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/gitleaks/gitleaks/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v8.30.1"}, "https://api.github.com/repos/google/osv-scanner/releases/tags/v2.8.0": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "osv-scanner_linux_amd64", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/google/osv-scanner/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "osv-scanner_darwin_arm64", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/google/osv-scanner/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v2.8.0"}, "https://api.github.com/repos/j178/prek/releases/tags/v0.6.1": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "prek-x86_64-unknown-linux-gnu.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/j178/prek/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "prek-aarch64-apple-darwin.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/j178/prek/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v0.6.1"}, "https://api.github.com/repos/jdx/fnox/releases/tags/v1.54.0": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "fnox-x86_64-unknown-linux-gnu.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/jdx/fnox/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "fnox-aarch64-apple-darwin.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/jdx/fnox/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v1.54.0"}, "https://api.github.com/repos/jdx/mise/releases/tags/v2026.12.10": {"assets": [], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v2026.12.10"}, "https://api.github.com/repos/jdx/mise/releases/tags/v2026.12.17": {"assets": [], "draft": false, "prerelease": false, "published_at": "2026-12-24T22:37:48Z", "tag_name": "v2026.12.17"}, "https://api.github.com/repos/jdx/mise/releases/tags/v2026.12.18": {"assets": [], "draft": false, "prerelease": false, "published_at": "2026-12-25T10:46:39Z", "tag_name": "v2026.12.18"}, "https://api.github.com/repos/mikefarah/yq/releases/tags/v4.55.1": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "yq_linux_amd64", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/mikefarah/yq/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "yq_darwin_arm64", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/mikefarah/yq/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v4.55.1"}, "https://api.github.com/repos/open-policy-agent/opa/releases/tags/v1.23.3": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "opa_linux_amd64_static", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/open-policy-agent/opa/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "opa_darwin_arm64_static", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/open-policy-agent/opa/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v1.23.3"}, "https://api.github.com/repos/open-policy-agent/opa/releases/tags/v1.23.4": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "opa_linux_amd64_static", "updated_at": "2026-12-24T12:00:00Z", "url": "https://api.github.com/repos/open-policy-agent/opa/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "opa_darwin_arm64_static", "updated_at": "2026-12-24T12:00:00Z", "url": "https://api.github.com/repos/open-policy-agent/opa/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-24T12:00:00Z", "tag_name": "v1.23.4"}, "https://api.github.com/repos/quint-co/quint/releases/tags/v0.35.0": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "quint-linux-amd64", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/quint-co/quint/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "quint-macos-arm64", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/quint-co/quint/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v0.35.0"}, "https://api.github.com/repos/rhysd/actionlint/releases/tags/v1.7.12": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "actionlint_1.7.12_linux_amd64.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/rhysd/actionlint/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "actionlint_1.7.12_darwin_arm64.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/rhysd/actionlint/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v1.7.12"}, "https://api.github.com/repos/zizmorcore/zizmor/releases/tags/v1.33.1": {"assets": [{"digest": "sha256:4b227c3b6c6d0cba663971b1e0ad5a9c10eae0cc40bf5690778201e08be5c9b5", "name": "zizmor-x86_64-unknown-linux-gnu.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/zizmorcore/zizmor/releases/assets/1001"}, {"digest": "sha256:eb5fbb30a3e66f0c574dc2aa2459151809a47c5263f9979f20a9a991036441e8", "name": "zizmor-aarch64-apple-darwin.tar.gz", "updated_at": "2026-12-10T12:00:00Z", "url": "https://api.github.com/repos/zizmorcore/zizmor/releases/assets/1002"}], "draft": false, "prerelease": false, "published_at": "2026-12-10T12:00:00Z", "tag_name": "v1.33.1"}}

reply(req) := {"status_code": 200, "body": mock_releases[req.url]} if {
	mock_releases[req.url]
} else := {"status_code": 404, "body": {}}

limited(_) := {"status_code": 403, "body": {}}

# Single shared `with` evaluation via cooldown.decision so allow and deny share OPA's virtual cache.
eval_decision(doc) := res if {
	res := cooldown.decision with input as doc with http.send as reply with cooldown.now_ns as now
}

bumped_mise := json.patch(base, [{"op": "replace", "path": "/manifest/layers/L0/pins/mise", "value": "2026.12.17"}])

valid_mise_advisory_records := {
	"GHSA-88vw-p7pp-r9v8": {
		"id": "GHSA-88vw-p7pp-r9v8",
		"affected_repos": ["jdx/mise"],
		"fixed_versions": ["2026.12.17"],
		"status": "PUBLISHED",
		"rejected": false,
		"withdrawn": false,
	},
	"GHSA-6mpx-394w-6p3x": {
		"id": "GHSA-6mpx-394w-6p3x",
		"affected_repos": ["jdx/mise"],
		"fixed_versions": ["2026.12.17"],
		"status": "PUBLISHED",
		"rejected": false,
		"withdrawn": false,
	},
}

valid_mise_exemption := {
	"version": "2026.12.17",
	"published_utc": "2026-12-24T22:37:48Z",
	"cooldown_complete_utc": "2026-12-31T22:37:48Z",
	"ghsas_fixed": ["GHSA-88vw-p7pp-r9v8", "GHSA-6mpx-394w-6p3x"],
	"applicability_confirmed": true,
	"verified_applicability": "Confirmed host runs mise with git-sourced tools exposed to GHSA-88vw-p7pp-r9v8.",
	"affected_surface": "mise.toml",
	"advisory_url": "https://github.com/jdx/mise/security/advisories/GHSA-88vw-p7pp-r9v8",
}

bumped_opa_base := json.patch(base, [
	{"op": "replace", "path": "/manifest/layers/L7/pins/opa", "value": "1.23.4"},
	{"op": "replace", "path": "/mise/tools/opa/0/version", "value": "1.23.4"},
	{"op": "replace", "path": "/mise/tools/opa/0/platforms.linux-x64/url", "value": "https://github.com/open-policy-agent/opa/releases/download/v1.23.4/opa_linux_amd64_static"},
	{"op": "replace", "path": "/mise/tools/opa/0/platforms.macos-arm64/url", "value": "https://github.com/open-policy-agent/opa/releases/download/v1.23.4/opa_darwin_arm64_static"},
	{"op": "add", "path": "/manifest/layers/L7/opa_security_patch_exemption", "value": {
		"version": "1.23.4",
		"published_utc": "2026-12-24T12:00:00Z",
		"cooldown_complete_utc": "2026-12-31T12:00:00Z",
		"cves_fixed": ["CVE-2026-123456"],
		"applicability_confirmed": true,
		"verified_applicability": "Repo evaluates OPA Rego policies on every PR via ci.yml and just policy.",
		"affected_surface": "policy/cooldown.rego",
		"advisory_url": "https://www.cve.org/CVERecord?id=CVE-2026-123456",
	}},
	{"op": "replace", "path": "/advisory_records", "value": {
		"CVE-2026-123456": {
			"id": "CVE-2026-123456",
			"affected_repos": ["open-policy-agent/opa"],
			"fixed_versions": ["1.23.4"],
			"status": "PUBLISHED",
			"rejected": false,
			"withdrawn": false,
		},
	}},
])

# --- Baseline & structural fail-closed tests ---

test_valid_baseline_allowed if {
	res := eval_decision(base)
	res.allow
	count(res.deny) == 0
}

test_empty_and_non_object_inputs_denied if {
	not cooldown.allow
	res_obj := eval_decision({})
	not res_obj.allow
	count(res_obj.deny) > 0
	res_arr := eval_decision([])
	not res_arr.allow
	count(res_arr.deny) > 0
}

test_missing_mise_denied if {
	res := eval_decision(json.patch(base, [{"op": "remove", "path": "/mise"}]))
	not res.allow
	"missing required object field: mise" in res.deny
}

test_missing_uv_denied if {
	res := eval_decision(json.patch(base, [{"op": "remove", "path": "/uv"}]))
	not res.allow
	"missing required object field: uv" in res.deny
}

test_missing_manifest_denied if {
	res := eval_decision(json.patch(base, [{"op": "remove", "path": "/manifest"}]))
	not res.allow
	"missing required object field: manifest" in res.deny
}

test_missing_pyproject_denied if {
	res := eval_decision(json.patch(base, [{"op": "remove", "path": "/pyproject"}]))
	not res.allow
	"missing required object field: pyproject" in res.deny
}

test_missing_tracked_files_denied if {
	res := eval_decision(json.patch(base, [{"op": "remove", "path": "/tracked_files"}]))
	not res.allow
	"missing required non-empty array field: tracked_files" in res.deny
}

test_missing_advisory_records_denied if {
	res := eval_decision(json.patch(base, [{"op": "remove", "path": "/advisory_records"}]))
	not res.allow
	"missing required object field: advisory_records" in res.deny
}

test_weakened_cooldown_days_denied if {
	res := eval_decision(json.patch(base, [{"op": "replace", "path": "/manifest/lockfile_cooldown_days", "value": 6}]))
	not res.allow
	"manifest.lockfile_cooldown_days must equal integer 7" in res.deny
}

test_weakened_uv_exclude_newer_span_denied if {
	res := eval_decision(json.patch(base, [{"op": "replace", "path": "/uv/options/exclude-newer-span", "value": "P1D"}]))
	not res.allow
	"uv.lock options.exclude-newer-span must equal P7D" in res.deny
}

# --- Expired exemptions & future-dated assets/releases ---

reply_opa_expired_replacement(req) := {"status_code": 200, "body": object.union(mock_releases[req.url], {"assets": [
	{"name": "opa_linux_amd64_static", "digest": sha_linux, "url": tool_asset_api("open-policy-agent/opa", 1001), "updated_at": "2026-12-31T11:59:59Z"},
	{"name": "opa_darwin_arm64_static", "digest": sha_macos, "url": tool_asset_api("open-policy-agent/opa", 1002), "updated_at": "2026-12-24T12:00:00Z"},
]})} if {
	endswith(req.url, "/open-policy-agent/opa/releases/tags/v1.23.4")
} else := reply(req)

reply_opa_future_asset(req) := {"status_code": 200, "body": object.union(mock_releases[req.url], {"assets": [
	{"name": "opa_linux_amd64_static", "digest": sha_linux, "url": tool_asset_api("open-policy-agent/opa", 1001), "updated_at": "2026-12-27T00:00:00Z"},
	{"name": "opa_darwin_arm64_static", "digest": sha_macos, "url": tool_asset_api("open-policy-agent/opa", 1002), "updated_at": "2026-12-24T12:00:00Z"},
]})} if {
	endswith(req.url, "/open-policy-agent/opa/releases/tags/v1.23.4")
} else := reply(req)

reply_future_published(req) := {"status_code": 200, "body": {
	"tag_name": "v0.6.1",
	"draft": false,
	"prerelease": false,
	"published_at": "2026-12-27T00:00:00Z",
	"assets": mock_releases["https://api.github.com/repos/j178/prek/releases/tags/v0.6.1"].assets,
}} if {
	endswith(req.url, "/j178/prek/releases/tags/v0.6.1")
} else := reply(req)

test_expired_exemption_and_replacement_asset_denied if {
	after_expiry := time.parse_rfc3339_ns("2026-12-31T12:00:01Z")
	res := cooldown.decision with input as bumped_opa_base with http.send as reply_opa_expired_replacement with cooldown.now_ns as after_expiry
	not res.allow
	some m1 in res.deny
	contains(m1, "expired at 2026-12-31T12:00:00Z")
	some m2 in res.deny
	contains(m2, "asset updated 2026-12-31T11:59:59Z")
}

test_future_asset_in_active_exemption_denied if {
	res := cooldown.decision with input as bumped_opa_base with http.send as reply_opa_future_asset with cooldown.now_ns as now
	not res.allow
	some m in res.deny
	contains(m, "GitHub asset updated_at 2026-12-27T00:00:00Z is in the future")
}

test_future_published_release_denied if {
	res := cooldown.decision with input as base with http.send as reply_future_published with cooldown.now_ns as now
	not res.allow
	some m in res.deny
	contains(m, "published_at 2026-12-27T00:00:00Z is in the future")
}

# --- Round-2 P1-02: Unrelated CVE bypass & fixed_versions binding ---

test_r2_p1_02_unrelated_log4j_cve_for_mise_2026_12_18_denied if {
	# Exact P1-02 counterexample: CVE-2021-44228 (Apache Log4j) cited for jdx/mise 2026.12.18.
	doc := json.patch(base, [
		{"op": "replace", "path": "/manifest/layers/L0/pins/mise", "value": "2026.12.18"},
		{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": {
			"version": "2026.12.18",
			"published_utc": "2026-12-25T10:46:39Z",
			"cooldown_complete_utc": "2027-01-01T10:46:39Z",
			"cves_fixed": ["CVE-2021-44228"],
			"applicability_confirmed": true,
			"verified_applicability": "Confirmed mise runtime invoked in ci.yml and local shells.",
			"affected_surface": "mise.toml",
			"advisory_url": "https://www.cve.org/CVERecord?id=CVE-2021-44228",
		}},
		{"op": "replace", "path": "/advisory_records", "value": {
			"CVE-2021-44228": {
				"id": "CVE-2021-44228",
				"affected_repos": ["apache/logging-log4j2"],
				"fixed_versions": ["2.15.0"],
				"status": "PUBLISHED",
				"rejected": false,
				"withdrawn": false,
			},
		}},
	])
	res := eval_decision(doc)
	not res.allow
	some m in res.deny
	contains(m, "lacks verified PUBLISHED repo/version-bound advisory record for CVE-2021-44228")
}

test_r2_p1_02_previous_patch_version_ghsa_denied_for_newer_version if {
	# GHSA-88vw-p7pp-r9v8 fixes 2026.12.17, NOT 2026.12.18.
	doc := json.patch(base, [
		{"op": "replace", "path": "/manifest/layers/L0/pins/mise", "value": "2026.12.18"},
		{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": object.union(valid_mise_exemption, {
			"version": "2026.12.18",
			"published_utc": "2026-12-25T10:46:39Z",
			"cooldown_complete_utc": "2027-01-01T10:46:39Z",
		})},
		{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
	])
	res := eval_decision(doc)
	not res.allow
	some m in res.deny
	contains(m, "lacks verified PUBLISHED repo/version-bound advisory record for GHSA-88vw-p7pp-r9v8")
}

# --- Round-2 P1-03: Negative applicability phrases, applicability_confirmed, & tracked_files ---

test_r2_p1_03_all_negative_and_placeholder_applicability_phrases_rejected if {
	every phrase in [
		"",
		"   ",
		"This repository is not affected.",
		"Applicability has not been verified.",
		"Host is unaffected by this CVE.",
		"This bug does not affect Linux CI.",
		"No impact on sota-harness workflows.",
		"Not applicable",
		"Not yet verified",
		"Unverified host exposure",
		"To be determined",
		"Status is pending review by owner",
		"Exposure unknown for current host",
		"TBD: awaiting confirmation",
		"TODO check if host uses git tools",
		"N/A for this repository config",
		"Placeholder text for patch window",
		"Awaiting confirmation from security team",
		"None of our hosts are affected",
	] {
		not cooldown.valid_applicability(phrase)
	}
	cooldown.valid_applicability("Confirmed host runs mise with git-sourced tools exposed to GHSA-88vw-p7pp-r9v8.")
}

test_r2_p1_03_not_affected_applicability_denied if {
	doc := json.patch(bumped_opa_base, [{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/verified_applicability", "value": "This repository is not affected."}])
	res := eval_decision(doc)
	not res.allow
	some m in res.deny
	contains(m, "requires non-placeholder verified_applicability rationale")
}

test_r2_p1_03_not_been_verified_applicability_denied if {
	doc := json.patch(bumped_opa_base, [{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/verified_applicability", "value": "Applicability has not been verified."}])
	res := eval_decision(doc)
	not res.allow
	some m in res.deny
	contains(m, "requires non-placeholder verified_applicability rationale")
}

test_r2_p1_03_applicability_confirmed_false_denied if {
	unconfirmed := json.patch(bumped_opa_base, [{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/applicability_confirmed", "value": false}])
	res := eval_decision(unconfirmed)
	not res.allow
	some m in res.deny
	contains(m, "requires applicability_confirmed == true")
}

test_r2_p1_03_deleted_affected_surface_denied if {
	deleted_file := json.patch(bumped_opa_base, [{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/affected_surface", "value": "tests/deleted_policy.py"}])
	res := eval_decision(deleted_file)
	not res.allow
	some m in res.deny
	contains(m, "is not a tracked repository file")
}

test_r2_p1_03_bak_affected_surface_denied if {
	bak_file := json.patch(bumped_opa_base, [{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/affected_surface", "value": "old-mise.toml.bak"}])
	res := eval_decision(bak_file)
	not res.allow
	some m in res.deny
	contains(m, "is not a tracked repository file")
}

# --- Round-2 P1-04: Extras & source identity in uv.lock dependency closure ---

test_r2_p1_04_missing_psycopg_binary_extra_and_package_denied if {
	# Remove psycopg's optional-dependencies.binary AND remove psycopg-binary from uv.lock.
	pkgs := [p |
		some orig in base.uv.package
		orig.name != "psycopg-binary"
		p := strip_psycopg_binary_extra(orig)
	]
	res := eval_decision(json.patch(base, [{"op": "replace", "path": "/uv/package", "value": pkgs}]))
	not res.allow
	some m in res.deny
	contains(m, "references undefined extra binary on dependency psycopg")
}

strip_psycopg_binary_extra(pkg) := object.remove(pkg, ["optional-dependencies"]) if {
	pkg.name == "psycopg"
} else := pkg

test_r2_p1_04_typoed_pydantic_ai_extra_denied if {
	# Change pydantic-ai-slim extra openai -> opneai on virtual root dev-dependencies.
	doc := json.patch(base, [{"op": "replace", "path": "/uv/package/0/dev-dependencies/agents/4/extra", "value": ["opneai"]}])
	res := eval_decision(doc)
	not res.allow
	some m in res.deny
	contains(m, "references undefined extra opneai on dependency pydantic-ai-slim")
}

test_r2_p1_04_mismatched_dependency_source_denied if {
	doc := json.patch(base, [{
		"op": "add",
		"path": "/uv/package/1/dependencies",
		"value": [{"name": "sqlalchemy", "source": {"registry": "https://evil.example/simple"}}],
	}])
	res := eval_decision(doc)
	not res.allow
	some m in res.deny
	contains(m, "references unresolved dependency")
}

# --- Round-2 P1-05: Full pyproject.toml virtual-root completeness ---

test_r2_p1_05_stripping_non_pinned_dev_deps_from_root_denied if {
	# Remove packaging, pydantic, pyyaml, tomli from virtual root dev-dependencies.dev.
	stripped := [d |
		some d in base.uv.package[0]["dev-dependencies"].dev
		not d.name in {"packaging", "pydantic", "pyyaml", "tomli"}
	]
	res := eval_decision(json.patch(base, [{"op": "replace", "path": "/uv/package/0/dev-dependencies/dev", "value": stripped}]))
	not res.allow
	every pkg in ["packaging", "pydantic", "pyyaml", "tomli"] {
		sprintf("pyproject.toml dependency-groups.dev package %s missing from uv.lock virtual root dev-dependencies.dev", [pkg]) in res.deny
	}
}

test_r2_p1_05_reduced_16_package_lock_with_stripped_declarations_denied if {
	# Keep only the 16 manifest-pinned Python packages and strip packaging/pydantic/pyyaml/tomli from uv.lock + root metadata.
	keep := {p | some p, _ in python_pin_versions}
	slim_pkgs := [p |
		some p in base.uv.package
		p.name in keep
	]
	slim_root := {
		"name": "sota-harness",
		"version": "1.0.0",
		"source": {"virtual": "."},
		"dev-dependencies": {"dev": [{"name": "ruff"}]},
	}
	res := eval_decision(json.patch(base, [{"op": "replace", "path": "/uv/package", "value": array.concat([slim_root], slim_pkgs)}]))
	not res.allow
	"pyproject.toml direct dependency pydantic is not resolved in uv.lock" in res.deny
}

# --- Round-2 P1-06: Strict PEP 625 .tar.gz sdist & PEP 427 wheel compatibility tags ---

test_r2_p1_06_zip_sdist_denied if {
	# .zip sdist rejected under strict PEP 625 (.tar.gz only).
	zip_sdist := json.patch(base, [{
		"op": "replace",
		"path": "/uv/package/1/sdist/url",
		"value": "https://files.pythonhosted.org/packages/aa/bb/alembic-1.20.1.zip",
	}])
	res := eval_decision(zip_sdist)
	not res.allow
	some m in res.deny
	contains(m, "does not match strict PEP 625 .tar.gz package/version identity")
}

test_r2_p1_06_bad_wheel_compat_tag_denied if {
	# Malformed wheel compatibility tag (% in python tag) rejected.
	bad_tag := json.patch(base, [{
		"op": "replace",
		"path": "/uv/package/1/wheels/0/url",
		"value": "https://files.pythonhosted.org/packages/aa/bb/alembic-1.20.1-%-none-any.whl",
	}])
	res := eval_decision(bad_tag)
	not res.allow
	some m in res.deny
	contains(m, "does not match PEP 427 package/version/tag identity")
}

test_r2_p1_06_wheel_and_sdist_filename_predicates if {
	cooldown.valid_wheel_filename("alembic", "1.20.1", "alembic-1.20.1-py3-none-any.whl")
	cooldown.valid_wheel_filename("alembic", "1.20.1", "alembic-1.20.1-1-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl")
	not cooldown.valid_wheel_filename("alembic", "1.20.1", "alembic-1.20.1.tar.gz")
	not cooldown.valid_wheel_filename("alembic", "1.20.1", "alembic-0.9.0-py3-none-any.whl")
	not cooldown.valid_wheel_filename("agent-client-protocol", "1.1.0", "aiobotocore-1.1.0-py3-none-any.whl")
	not cooldown.valid_wheel_filename("alembic", "1.20.1", "alembic-1.20.1-%-none-any.whl")
	not cooldown.valid_wheel_filename("alembic", "1.20.1", "alembic-1.20.1-abc-py3-none-any.whl")
	cooldown.valid_sdist_filename("alembic", "1.20.1", "alembic-1.20.1.tar.gz")
	not cooldown.valid_sdist_filename("alembic", "1.20.1", "alembic-1.20.1.zip")
	not cooldown.valid_sdist_filename("alembic", "1.20.1", "alembic-1.20.1-py3-none-any.whl")
}

# --- Round-1 regressions (CVE syntax/year/rejected, partial mise/uv, url_api, release identity) ---

test_cve_syntax_future_year_and_rejected_record_denied if {
	not cooldown.valid_cve("CVE-2026-01234") with cooldown.now_ns as now
	not cooldown.valid_cve("CVE-2026-0000") with cooldown.now_ns as now
	not cooldown.valid_cve("CVE-2099-1234") with cooldown.now_ns as now
	cooldown.valid_cve("CVE-2026-0001") with cooldown.now_ns as now
	cooldown.valid_cve("CVE-2026-123456") with cooldown.now_ns as now

	rejected := json.patch(bumped_opa_base, [
		{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/cves_fixed", "value": ["CVE-2014-10000"]},
		{"op": "replace", "path": "/manifest/layers/L7/opa_security_patch_exemption/advisory_url", "value": "https://www.cve.org/CVERecord?id=CVE-2014-10000"},
		{"op": "replace", "path": "/advisory_records", "value": {"CVE-2014-10000": {"id": "CVE-2014-10000", "affected_repos": ["open-policy-agent/opa"], "fixed_versions": ["1.23.4"], "status": "REJECTED", "rejected": true, "withdrawn": true}}},
	])
	not eval_decision(rejected).allow
}

test_partial_mise_missing_prek_denied if {
	no_prek := json.patch(base, [
		{"op": "remove", "path": "/manifest/layers/L0/pins/prek"},
		{"op": "remove", "path": "/mise/tools/prek"},
	])
	res := eval_decision(no_prek)
	not res.allow
	"required canonical tool prek missing from mise.lock" in res.deny
}

test_partial_uv_missing_virtual_root_denied if {
	no_root := [p | some p in base.uv.package; p.name != "sota-harness"]
	res := eval_decision(json.patch(base, [{"op": "replace", "path": "/uv/package", "value": no_root}]))
	not res.allow
	"uv.lock must contain exactly 1 virtual root package (sota-harness), got 0" in res.deny
}

test_partial_uv_pkg_without_wheels_or_sdist_denied if {
	bare_pkg := json.patch(base, [{
		"op": "add",
		"path": "/uv/package/-",
		"value": {"name": "ghost-pkg", "version": "2.0.0", "source": {"registry": "https://pypi.org/simple"}},
	}])
	res := eval_decision(bare_pkg)
	not res.allow
	"uv.lock registry package ghost-pkg 2.0.0 has neither wheels nor sdist" in res.deny
}

test_mise_lock_non_canonical_url_api_denied if {
	bad_quint := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/github:quint-co~1quint/0/platforms.linux-x64/url_api",
		"value": "https://example.org/old-asset",
	}])
	res := eval_decision(bad_quint)
	not res.allow
	some m in res.deny
	contains(m, "url_api https://example.org/old-asset is not a canonical GitHub asset API URL for quint-co/quint")
}

test_mise_lock_mismatched_asset_id_url_api_denied if {
	wrong_id := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/github:quint-co~1quint/0/platforms.linux-x64/url_api",
		"value": "https://api.github.com/repos/quint-co/quint/releases/assets/9999",
	}])
	res := eval_decision(wrong_id)
	not res.allow
	some m in res.deny
	contains(m, "does not match GitHub asset url")
}

test_mismatched_prek_tag_version_denied if {
	bad_tag := json.patch(base, [
		{"op": "replace", "path": "/manifest/layers/L0/pins/prek", "value": "0.6.2"},
		{"op": "replace", "path": "/mise/tools/prek/0/version", "value": "0.6.2"},
	])
	not eval_decision(bad_tag).allow
}

test_split_python_build_tags_denied if {
	split_py := json.patch(base, [{
		"op": "replace",
		"path": "/mise/tools/python/0/platforms.linux-x64/url",
		"value": "https://github.com/astral-sh/python-build-standalone/releases/download/20261201/cpython-3.13.18+20261201-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz",
	}])
	not eval_decision(split_py).allow
}

test_valid_ghsa_exemption_allowed if {
	valid_mise := json.patch(bumped_mise, [
		{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": valid_mise_exemption},
		{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
	])
	res := eval_decision(valid_mise)
	res.allow
	count(res.deny) == 0
}

test_valid_cve_exemption_allowed if {
	res := eval_decision(bumped_opa_base)
	res.allow
	count(res.deny) == 0
}

test_blank_ghsa_exemption_denied if {
	ex := object.union(valid_mise_exemption, {"ghsas_fixed": [""]})
	doc := json.patch(bumped_mise, [
		{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex},
		{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
	])
	not eval_decision(doc).allow
}

test_null_ghsa_exemption_denied if {
	ex := object.union(valid_mise_exemption, {"ghsas_fixed": [null]})
	doc := json.patch(bumped_mise, [
		{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex},
		{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
	])
	not eval_decision(doc).allow
}

test_tbd_ghsa_exemption_denied if {
	ex := object.union(valid_mise_exemption, {"ghsas_fixed": "TBD"})
	doc := json.patch(bumped_mise, [
		{"op": "add", "path": "/manifest/layers/L0/mise_security_patch_exemption", "value": ex},
		{"op": "replace", "path": "/advisory_records", "value": valid_mise_advisory_records},
	])
	not eval_decision(doc).allow
}

test_github_api_outage_denied_fail_closed if {
	res := cooldown.decision with input as base with http.send as limited with cooldown.now_ns as now
	not res.allow
	count(res.deny) == 19
}

test_one_second_before_cooldown_unlock_denied if {
	before_unlock := time.parse_rfc3339_ns("2026-12-31T22:37:47Z")
	not cooldown.allow with input as bumped_mise with http.send as reply with cooldown.now_ns as before_unlock
}

test_exact_cooldown_unlock_second_allowed if {
	at_unlock := time.parse_rfc3339_ns("2026-12-31T22:37:48Z")
	cooldown.allow with input as bumped_mise with http.send as reply with cooldown.now_ns as at_unlock
}
