"""启动时生成演练用证书：一张自签根 CA，两张服务器证书。

- good：SAN = device-reg.example.com（设备期望的登记服务名称）
- bad ：SAN = not-device-reg.example.com（同一 CA 签发，信任链有效，
         但名称不符，用于模拟「证书名称不符」——主机名校验失败）
"""
from __future__ import annotations

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SERVER_NAME = "device-reg.example.com"
BAD_SERVER_NAME = "not-device-reg.example.com"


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


def generate_all(workdir: str) -> dict:
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = _new_key()
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(_name("Rehearsal Root CA"))
        .issuer_name(_name("Rehearsal Root CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    def make_server_cert(common_name: str):
        key = _new_key()
        cert = (
            x509.CertificateBuilder()
            .subject_name(_name(common_name))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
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
            .sign(ca_key, hashes.SHA256())
        )
        return key, cert

    good_key, good_cert = make_server_cert(SERVER_NAME)
    bad_key, bad_cert = make_server_cert(BAD_SERVER_NAME)

    d = Path(workdir)
    (d / "good.pem").write_bytes(good_cert.public_bytes(serialization.Encoding.PEM))
    (d / "good.key").write_bytes(_pem_key(good_key))
    (d / "bad.pem").write_bytes(bad_cert.public_bytes(serialization.Encoding.PEM))
    (d / "bad.key").write_bytes(_pem_key(bad_key))

    return {
        "ca_pem": ca_cert.public_bytes(serialization.Encoding.PEM).decode(),
        "good_cert": str(d / "good.pem"),
        "good_key": str(d / "good.key"),
        "bad_cert": str(d / "bad.pem"),
        "bad_key": str(d / "bad.key"),
    }
