#!/usr/bin/env python3
"""Verifica soporte de criptografía post-cuántica (PQC) en una lista de sitios.

Intercambio de claves: envía un ClientHello TLS 1.3 sin key_share. Si el servidor
soporta alguno de los grupos ofrecidos, responde HelloRetryRequest indicando cuál.
No requiere dependencias externas ni OpenSSL con soporte PQC.

Certificado: lee el algoritmo de firma del certificado hoja.

Uso:
    python pqc_check.py urls.txt
    python pqc_check.py urls.txt --csv resultado.csv --json resultado.json
"""

import argparse
import csv
import hashlib
import ipaddress
import json
import os
import socket
import ssl
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit

# Grupos de intercambio de claves (registro IANA "TLS Supported Groups")
PQC_GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x6399: "X25519Kyber768Draft00 (obsoleto)",
}
CLASSIC_GROUPS = {0x001D: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1"}
GROUP_NAMES = {**PQC_GROUPS, **CLASSIC_GROUPS}

# OIDs de firma post-cuántica (FIPS 204 ML-DSA, FIPS 205 SLH-DSA)
PQC_SIG_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    **{f"2.16.840.1.101.3.4.3.{n}": "SLH-DSA" for n in range(20, 32)},
}
CLASSIC_SIG_OIDS = {
    "1.2.840.113549.1.1.5": "RSA-SHA1",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.113549.1.1.11": "RSA-SHA256",
    "1.2.840.113549.1.1.12": "RSA-SHA384",
    "1.2.840.113549.1.1.13": "RSA-SHA512",
    "1.2.840.10045.4.3.2": "ECDSA-SHA256",
    "1.2.840.10045.4.3.3": "ECDSA-SHA384",
    "1.2.840.10045.4.3.4": "ECDSA-SHA512",
    "1.3.101.112": "Ed25519",
}

# SHA-256("HelloRetryRequest"), RFC 8446 sección 4.1.3
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()


class TLSRejected(Exception):
    """El servidor respondió y rechazó la oferta (alerta TLS o versión antigua)."""


def vec(data, size):
    """Vector TLS: longitud en `size` bytes seguida de los datos."""
    return len(data).to_bytes(size, "big") + data


def extension(ext_type, data):
    return struct.pack("!H", ext_type) + vec(data, 2)


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def build_client_hello(host, groups):
    exts = b""
    if not is_ip(host):  # SNI no admite direcciones IP
        exts += extension(0, vec(b"\x00" + vec(host.encode("ascii"), 2), 2))
    exts += extension(10, vec(b"".join(struct.pack("!H", g) for g in groups), 2))
    # Firmas: ECDSA, RSA-PSS, RSA, Ed25519 y ML-DSA
    sigs = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
            0x0401, 0x0501, 0x0601, 0x0807, 0x0904, 0x0905, 0x0906]
    exts += extension(13, vec(b"".join(struct.pack("!H", s) for s in sigs), 2))
    exts += extension(43, vec(b"\x03\x04", 1))  # supported_versions: TLS 1.3
    exts += extension(51, vec(b"", 2))          # key_share vacío

    body = (
        b"\x03\x03"
        + os.urandom(32)
        + vec(os.urandom(32), 1)                 # session_id (compatibilidad)
        + vec(b"\x13\x01\x13\x02\x13\x03", 2)    # cipher suites TLS 1.3
        + vec(b"\x00", 1)                        # sin compresión
        + vec(exts, 2)
    )
    handshake = b"\x01" + vec(body, 3)
    return b"\x16\x03\x01" + vec(handshake, 2)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("conexión cerrada por el servidor")
        buf += chunk
    return buf


def read_server_hello(sock):
    handshake = b""
    while True:
        header = recv_exact(sock, 5)
        content_type, length = header[0], int.from_bytes(header[3:5], "big")
        if length > 18432:
            raise ValueError("la respuesta no es TLS")
        payload = recv_exact(sock, length)
        if content_type == 21:
            raise TLSRejected(f"alerta TLS {payload[1] if len(payload) > 1 else '?'}")
        if content_type != 22:
            raise ValueError("la respuesta no es TLS")
        handshake += payload
        if len(handshake) >= 4:
            size = int.from_bytes(handshake[1:4], "big")
            if len(handshake) >= 4 + size:
                if handshake[0] != 2:
                    raise ValueError("se esperaba ServerHello")
                return handshake[4:4 + size]


def parse_server_hello(body):
    """Devuelve el grupo elegido en un HelloRetryRequest TLS 1.3."""
    random = body[2:34]
    pos = 35 + body[34] + 3  # session_id, cipher suite, compresión
    version, group = None, None
    end = pos + 2 + int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    while pos + 4 <= min(end, len(body)):
        ext_type, length = struct.unpack("!HH", body[pos:pos + 4])
        data = body[pos + 4:pos + 4 + length]
        if ext_type == 43:
            version = int.from_bytes(data, "big")
        elif ext_type == 51:
            group = int.from_bytes(data[:2], "big")
        pos += 4 + length
    if version != 0x0304:
        raise TLSRejected("sin TLS 1.3")
    if random != HRR_RANDOM or group is None:
        raise ValueError("respuesta inesperada (no es HelloRetryRequest)")
    return group


def probe(host, port, groups, timeout):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(build_client_hello(host, groups))
        group = parse_server_hello(read_server_hello(sock))
    if group not in groups:
        raise ValueError(f"el servidor eligió un grupo no ofrecido: 0x{group:04x}")
    return group


def der_read(data, pos):
    """Lee un elemento DER; devuelve (tag, inicio_contenido, fin)."""
    tag, length = data[pos], data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, pos, pos + length


def decode_oid(raw):
    values, acc = [], 0
    for byte in raw:
        acc = (acc << 7) | (byte & 0x7F)
        if not byte & 0x80:
            values.append(acc)
            acc = 0
    first = min(values[0] // 40, 2)
    return ".".join(map(str, [first, values[0] - 40 * first, *values[1:]]))


def cert_signature(host, port, timeout):
    """Algoritmo de firma del certificado hoja. No valida la cadena."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # solo inventario, no se envían datos
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    _, start, _ = der_read(der, 0)
    _, _, tbs_end = der_read(der, start)
    _, alg_start, _ = der_read(der, tbs_end)
    _, oid_start, oid_end = der_read(der, alg_start)
    oid = decode_oid(der[oid_start:oid_end])
    name = PQC_SIG_OIDS.get(oid) or CLASSIC_SIG_OIDS.get(oid) or oid
    return name, oid in PQC_SIG_OIDS


def parse_target(url):
    parts = urlsplit(url if "://" in url else f"//{url}")
    if not parts.hostname:
        raise ValueError("URL sin host")
    host = parts.hostname.encode("idna").decode("ascii")
    # http:// se revisa igualmente por 443
    port = parts.port if parts.port and parts.scheme != "http" else 443
    return host, port


def check(url, timeout):
    result = {
        "url": url, "host": "", "port": "", "estado": "ERROR",
        "grupos_pqc": [], "grupo_preferido": "", "firma_certificado": "",
        "certificado_pqc": False, "detalle": "",
    }
    try:
        host, port = parse_target(url)
        result.update(host=host, port=port)
    except (ValueError, UnicodeError) as e:
        result["detalle"] = f"URL inválida: {e}"
        return result

    # 1. Línea base: ¿habla TLS 1.3?
    try:
        probe(host, port, list(CLASSIC_GROUPS), timeout)
    except TLSRejected as e:
        result.update(estado="SIN_TLS13", detalle=str(e))
    except (OSError, ValueError, IndexError) as e:
        result["detalle"] = str(e) or type(e).__name__
        return result

    # 2. Cada grupo PQC por separado
    unknown = []
    if result["estado"] != "SIN_TLS13":
        for group, name in PQC_GROUPS.items():
            try:
                probe(host, port, [group], timeout)
                result["grupos_pqc"].append(name)
            except TLSRejected:
                pass
            except (OSError, ValueError, IndexError) as e:
                unknown.append(f"{name}: {e or type(e).__name__}")

        # 3. ¿Qué elige el servidor si se ofrece todo?
        try:
            chosen = probe(host, port, [*PQC_GROUPS, *CLASSIC_GROUPS], timeout)
            result["grupo_preferido"] = GROUP_NAMES[chosen]
        except (TLSRejected, OSError, ValueError, IndexError):
            pass

        if result["grupos_pqc"]:
            result["estado"] = "PQC"
        elif unknown:
            result["estado"] = "INDETERMINADO"
        else:
            result["estado"] = "SIN_PQC"
        result["detalle"] = "; ".join(unknown)

    # 4. Firma del certificado
    try:
        result["firma_certificado"], result["certificado_pqc"] = cert_signature(host, port, timeout)
    except (OSError, ValueError, IndexError, TypeError) as e:
        result["detalle"] = "; ".join(filter(None, [result["detalle"], f"certificado: {e}"]))
    return result


def load_urls(path):
    with open(path, encoding="utf-8-sig") as f:
        lines = (line.strip() for line in f)
        return list(dict.fromkeys(l for l in lines if l and not l.startswith("#")))


def run_checks(urls, timeout, workers):
    """Revisa los sitios en paralelo mostrando el avance en stderr."""
    total = len(urls)
    results = [None] * total  # conserva el orden del archivo
    start = time.monotonic()
    print(f"Revisando {total} sitios con {min(workers, total)} hilos...", file=sys.stderr, flush=True)

    pool = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {pool.submit(check, url, timeout): i for i, url in enumerate(urls)}
        for done, future in enumerate(as_completed(futures), 1):
            r = results[futures[future]] = future.result()
            print(f"[{done:>{len(str(total))}}/{total}] {done * 100 // total:>3}%  "
                  f"{time.monotonic() - start:6.1f}s  {r['host'] or r['url']} -> {r['estado']}",
                  file=sys.stderr, flush=True)
    finally:
        pool.shutdown(cancel_futures=True)  # Ctrl+C descarta los pendientes

    print(file=sys.stderr, flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description="Verifica uso de PQC en una lista de URLs.")
    parser.add_argument("archivo", help="archivo de texto con una URL por línea")
    parser.add_argument("--csv", help="guardar resultados en CSV")
    parser.add_argument("--json", help="guardar resultados en JSON")
    parser.add_argument("--timeout", type=float, default=8.0, help="segundos por conexión (8)")
    parser.add_argument("-t", "--hilos", type=int, default=10, help="sitios en paralelo (10)")
    args = parser.parse_args()

    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")

    try:
        urls = load_urls(args.archivo)
    except OSError as e:
        sys.exit(f"No se pudo leer {args.archivo}: {e}")
    if not urls:
        sys.exit("La lista de URLs está vacía.")

    results = run_checks(urls, args.timeout, max(1, args.hilos))

    width = max(len(r["host"] or r["url"]) for r in results)
    print(f"{'SITIO':<{width}}  {'ESTADO':<13}  {'PREFERIDO':<20}  {'CERTIFICADO':<14}  GRUPOS PQC / DETALLE")
    for r in results:
        info = ", ".join(r["grupos_pqc"]) or r["detalle"]
        print(f"{r['host'] or r['url']:<{width}}  {r['estado']:<13}  {r['grupo_preferido'] or '-':<20}  "
              f"{r['firma_certificado'] or '-':<14}  {info}")

    total = len(results)
    with_pqc = sum(r["estado"] == "PQC" for r in results)
    pqc_certs = sum(r["certificado_pqc"] for r in results)
    print(f"\nTotal: {total} | Con PQC en intercambio de claves: {with_pqc} | Con certificado PQC: {pqc_certs}")

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=results[0].keys())
            writer.writeheader()
            writer.writerows({**r, "grupos_pqc": " ".join(r["grupos_pqc"])} for r in results)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
