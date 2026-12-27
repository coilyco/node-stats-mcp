"""The kubeconfig transport leaves nothing behind in the temp directory (COI-1672)."""

import base64
import shutil
import subprocess
import tempfile

import pytest

from node_stats_mcp import server

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


def _kubeconfig(tmp_path):
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )
    b64 = lambda path: base64.b64encode(path.read_bytes()).decode()  # noqa: E731
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "kc.yaml").write_text(
        "server: https://localhost:6443\n"
        f"certificate-authority-data: {b64(cert)}\n"
        f"client-certificate-data: {b64(cert)}\n"
        f"client-key-data: {b64(key)}\n"
    )
    return root


def test_client_cert_data_leaves_no_temp_files(tmp_path, monkeypatch):
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    monkeypatch.setattr(server, "ROOTFS", str(_kubeconfig(tmp_path)))
    monkeypatch.setattr(server, "_KUBECONFIG_PATH", "/etc/kc.yaml")

    for _ in range(3):
        transport = server._load_kubeconfig_transport()
        assert transport is not None and transport.ssl_context is not None

    assert list(scratch.iterdir()) == []
