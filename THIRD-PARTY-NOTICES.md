# Third-party acknowledgments and license inventory

Review date: 2026-12-25. Scope: the Python packages locked in `core/requirements.txt` and `core/requirements-test.txt`. This is an inventory, not an SBOM or a license clearance certificate. All upstream rights remain with their respective owners. The repository's own licenses (MIT and FSL-1.1-ALv2, see LICENSING.md) do not replace third-party terms.

## Python dependency inventory

The license is what each package declares in its PyPI metadata for the exact locked version. All are permissive: none is GPL, LGPL, AGPL or MPL. The license text inside each package has not been read one by one. Dependabot changes versions after this date, so compare with the lock files. Platform markers are retained.

| Scope | Locked dependency | Declared license | Source |
|---|---|---|---|
| runtime | `annotated-doc==0.0.7` | MIT | [PyPI](https://pypi.org/project/annotated-doc/0.0.7/) |
| runtime | `annotated-types==0.8.0` | MIT | [PyPI](https://pypi.org/project/annotated-types/0.8.0/) |
| runtime | `anyio==4.16.0` | MIT | [PyPI](https://pypi.org/project/anyio/4.16.0/) |
| runtime | `cffi==2.1.1 ; platform_python_implementation != 'PyPy'` | MIT-0 | [PyPI](https://pypi.org/project/cffi/2.1.1/) |
| runtime | `click==8.5.1` | BSD-3-Clause | [PyPI](https://pypi.org/project/click/8.5.1/) |
| runtime | `cryptography==51.0.1` | Apache-2.0 OR BSD-3-Clause | [PyPI](https://pypi.org/project/cryptography/51.0.1/) |
| runtime | `fastapi==0.168.3` | MIT | [PyPI](https://pypi.org/project/fastapi/0.168.3/) |
| runtime | `h11==0.16.0` | MIT | [PyPI](https://pypi.org/project/h11/0.16.0/) |
| runtime | `idna==3.22` | BSD-3-Clause | [PyPI](https://pypi.org/project/idna/3.22/) |
| runtime | `opentelemetry-api==1.46.1` | Apache-2.0 | [PyPI](https://pypi.org/project/opentelemetry-api/1.46.1/) |
| runtime | `pycparser==3.12 ; implementation_name != 'PyPy' and platform_python_implementation != 'PyPy'` | BSD-3-Clause | [PyPI](https://pypi.org/project/pycparser/3.12/) |
| runtime | `pydantic==2.14.4` | MIT | [PyPI](https://pypi.org/project/pydantic/2.14.4/) |
| runtime | `pydantic-core==2.50.5` | MIT | [PyPI](https://pypi.org/project/pydantic-core/2.50.5/) |
| runtime | `starlette==1.11.0` | BSD-3-Clause | [PyPI](https://pypi.org/project/starlette/1.11.0/) |
| runtime | `typing-extensions==4.16.0` | PSF-2.0 | [PyPI](https://pypi.org/project/typing-extensions/4.16.0/) |
| runtime | `typing-inspection==0.4.5` | MIT | [PyPI](https://pypi.org/project/typing-inspection/0.4.5/) |
| runtime | `uvicorn==0.58.0` | BSD-3-Clause | [PyPI](https://pypi.org/project/uvicorn/0.58.0/) |
| test | `anyio==4.16.0 ; sys_platform != 'emscripten'` | MIT | [PyPI](https://pypi.org/project/anyio/4.16.0/) |
| test | `colorama==0.4.6 ; sys_platform == 'win32'` | BSD License (from its classifier) | [PyPI](https://pypi.org/project/colorama/0.4.6/) |
| test | `h11==0.16.0 ; sys_platform != 'emscripten'` | MIT | [PyPI](https://pypi.org/project/h11/0.16.0/) |
| test | `httpcore2==2.18.1 ; sys_platform != 'emscripten'` | BSD-3-Clause | [PyPI](https://pypi.org/project/httpcore2/2.18.1/) |
| test | `httpx2==2.18.1` | BSD-3-Clause | [PyPI](https://pypi.org/project/httpx2/2.18.1/) |
| test | `httpx2-jsfetch==1.0 ; sys_platform == 'emscripten'` | BSD-3-Clause | [PyPI](https://pypi.org/project/httpx2-jsfetch/1.0/) |
| test | `idna==3.22` | BSD-3-Clause | [PyPI](https://pypi.org/project/idna/3.22/) |
| test | `iniconfig==2.3.1` | MIT | [PyPI](https://pypi.org/project/iniconfig/2.3.1/) |
| test | `packaging==26.4` | Apache-2.0 OR BSD-2-Clause | [PyPI](https://pypi.org/project/packaging/26.4/) |
| test | `pluggy==1.7.0` | MIT | [PyPI](https://pypi.org/project/pluggy/1.7.0/) |
| test | `pygments==2.21.0` | BSD-2-Clause | [PyPI](https://pypi.org/project/pygments/2.21.0/) |
| test | `pytest==9.2.0` | MIT | [PyPI](https://pypi.org/project/pytest/9.2.0/) |
| test | `truststore==0.10.5 ; sys_platform != 'emscripten'` | MIT | [PyPI](https://pypi.org/project/truststore/0.10.5/) |
| test | `typing-extensions==4.16.0 ; (python_full_version < '3.15' and sys_platform != 'emscripten') or (python_full_version < '3.13' and sys_platform == 'emscripten')` | PSF-2.0 | [PyPI](https://pypi.org/project/typing-extensions/4.16.0/) |

## Standards and project acknowledgments

The project documentation identifies RFC 9162 (Certificate Transparency, Merkle proofs), RFC 8032 (Ed25519), and NIST FIPS 204 (ML-DSA). Credit the standards authors, contributors and implementers; use the normative sources: https://www.rfc-editor.org/rfc/rfc9162.html ; https://www.rfc-editor.org/rfc/rfc8032.html ; https://csrc.nist.gov/pubs/fips/204/final . A reference to a standard does not imply endorsement, validation, certification or ownership of the standard.

The README discloses extensive AI-assisted development. Preserve human-authorship evidence, contributor records and relevant AI service terms. This is not a representation that any tool or contributor has transferred rights beyond documented terms.

## Release review still required

Capture resolved platform-specific packages and OS/base-image components, CI actions, Rust/JavaScript/native dependencies where present, optional dependencies, copied snippets, test vectors, generated assets, and full release contents. Record version, source URL, license expression, copyright, modified/bundled status and license-text location. Retain all applicable original notices; do not certify absence of copyleft or third-party source based on this list alone. Resolve every unknown or document a justified non-distribution decision before commercial clearance.
