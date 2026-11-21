"""启动时生成演练用自签 CA，并按服务名按需签发服务器证书。

- 每个已发布的服务名使用自己的证书（SAN = 服务名），
  样例云端在 TLS 握手时按 SNI 选择。
- 另有一张固定「名称不符」证书（同一 CA 签发，信任链有效但名称
  与任何已发布服务名都不匹配），用于模拟证书名称不符场景。
- 所有证书均由同一个内存中的 CA 现场签发，签发结果缓存在临时目录。
"""
from __future__ import annotations

import datetime
import hashlib
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

BAD_SERVER_NAME = "not-the-requested-service.invalid"


def _new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(common_name: str) -> x509.Name:
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "reg-rehearsal"),
    ])


def _pem_key(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )


class CertificateAuthority:
    """演练用 CA：持有根密钥，可按服务名签发并缓存服务器证书。"""

    def __init__(self, workdir: str):
        self._dir = Path(workdir)
        self._dir.mkdir(parents=True, exist_ok=True)
        now = datetime.datetime.now(datetime.timezone.utc)

        self._ca_key = _new_key()
        self._ca_cert = (
            x509.CertificateBuilder()
            .subject_name(_name("Rehearsal Root CA"))
            .issuer_name(_name("Rehearsal Root CA"))
            .public_key(self._ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None),
                           critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(self._ca_key, hashes.SHA256())
        )
        self._not_before = now - datetime.timedelta(days=1)
        self._not_after = now + datetime.timedelta(days=3650)
        self._lock = threading.Lock()
        self._issued: dict[str, dict[str, str]] = {}

        self.ca_pem = self._ca_cert.public_bytes(
            serialization.Encoding.PEM).decode()
        # 固定名称不符证书：被 SNI 回调显式选中时使用
        self.mismatch = self.issue(BAD_SERVER_NAME)

    def issue(self, common_name: str) -> dict[str, str]:
        """签发（或取缓存）服务名证书，返回 cert/key 文件路径。

        同一服务名只签发一次；文件名用服务名哈希，避免路径注入。
        """
        with self._lock:
            cached = self._issued.get(common_name)
            if cached is not None:
                return dict(cached)

            key = _new_key()
            cert = (
                x509.CertificateBuilder()
                .subject_name(_name(common_name))
                .issuer_name(self._ca_cert.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(self._not_before)
                .not_valid_after(self._not_after)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                               critical=True)
                .add_extension(
                    x509.SubjectAlternativeName([x509.DNSName(common_name)]),
                    critical=False,
                )
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True, content_commitment=False,
                        key_encipherment=True, data_encipherment=False,
                        key_agreement=False, key_cert_sign=False, crl_sign=False,
                        encipher_only=False, decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(
                    x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                    critical=False,
                )
                .sign(self._ca_key, hashes.SHA256())
            )

            slug = hashlib.sha256(common_name.encode()).hexdigest()[:20]
            cert_path = self._dir / f"{slug}.pem"
            key_path = self._dir / f"{slug}.key"
            cert_path.write_bytes(
                cert.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(_pem_key(key))

            paths = {"cert": str(cert_path), "key": str(key_path)}
            self._issued[common_name] = paths
            return dict(paths)
