"""Executa a demonstração C com certificados de teste e verifica os ficheiros DER."""

import argparse
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def executar(pasta, *comando, codigo=0):
    resultado = subprocess.run(comando, cwd=pasta, capture_output=True, text=True, timeout=30)
    saida = resultado.stdout + resultado.stderr
    if resultado.returncode != codigo:
        raise RuntimeError(f"{' '.join(map(str, comando))}\n{saida}")
    return saida


def criar_ca(openssl, pasta, raiz):
    executar(pasta, openssl, "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-sha256", "-days", "2", "-subj", f"/CN=Sigblock {raiz}", "-keyout", f"{raiz}.key", "-out", f"{raiz}.crt", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")


def emitir_certificado(openssl, pasta, nome, raiz, cn, extensoes, serie="2"):
    (pasta / f"{nome}.ext").write_text(extensoes)
    executar(pasta, openssl, "req", "-new", "-newkey", "rsa:2048", "-noenc", "-sha256", "-subj", f"/CN={cn}", "-keyout", f"{nome}.key", "-out", f"{nome}.csr")
    executar(pasta, openssl, "x509", "-req", "-in", f"{nome}.csr", "-CA", f"{raiz}.crt", "-CAkey", f"{raiz}.key", "-set_serial", serie, "-days", "2", "-sha256", "-extfile", f"{nome}.ext", "-out", f"{nome}.crt")


def preparar_certificados(openssl, pasta, nome="tsa", raiz="ca"):
    uso = "timeStamping" if nome == "tsa" else "emailProtection"
    extensoes = (
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        f"extendedKeyUsage=critical,{uso}\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
    )
    criar_ca(openssl, pasta, raiz)
    emitir_certificado(openssl, pasta, nome, raiz, f"Sigblock {nome}", extensoes)


def verificar_ficheiros(openssl, pasta):
    verificar = [openssl, "ts", "-verify", "-queryfile", "request.tsq", "-CAfile", "ca.crt"]
    executar(pasta, *verificar, "-in", "response.tsr")
    print("OK: openssl ts aceitou a resposta original")

    saida = executar(pasta, *verificar, "-in", "tampered.tsr", codigo=1)
    if "digest failure" not in saida.lower():
        raise RuntimeError(f"Motivo inesperado para a rejeição do DID alterado.\n{saida}")
    print("OK: openssl ts detetou a alteração nos dados assinados")

    descricao = executar(pasta, openssl, "ts", "-reply", "-in", "response.tsr", "-text")
    (pasta / "response.txt").write_text(descricao)


def testar_cms(programa, openssl, pasta, certificados):
    autor = certificados / "autor.crt"
    chave = certificados / "autor.key"
    ca_autor = certificados / "ca-autor.crt"
    ca_tsa = certificados / "ca.crt"
    tsa = certificados / "tsa.crt"
    chave_tsa = certificados / "tsa.key"
    documento = pasta / "documento.bin"
    original = b"Primeira linha\r\nSegunda linha\x00\xff"
    documento.write_bytes(original)

    executar(pasta, programa, "assinar", documento, autor, chave, "autor.p7s")
    executar(pasta, programa, "pedir", "autor.p7s", "pedido.tsq")
    executar(pasta, programa, "emitir", "pedido.tsq", tsa, chave_tsa, "resposta.tsr")
    verificar = [programa, "verificar", documento, "autor.p7s", "pedido.tsq", "resposta.tsr"]
    print(executar(pasta, *verificar, ca_autor, ca_tsa), end="")

    executar(pasta, openssl, "cms", "-verify", "-binary", "-inform", "DER", "-in", "autor.p7s", "-content", documento, "-CAfile", ca_autor, "-out", "recuperado.bin")
    if (pasta / "recuperado.bin").read_bytes() != original:
        raise RuntimeError("Os bytes verificados pelo OpenSSL diferem do documento.")
    executar(pasta, openssl, "ts", "-verify", "-queryfile", "pedido.tsq", "-in", "resposta.tsr", "-CAfile", ca_tsa)
    print("OK: CMS e timestamp aceites pelo OpenSSL")

    documento.write_bytes(original + b"!")
    executar(pasta, *verificar, ca_autor, ca_tsa, codigo=1)
    documento.write_bytes(original)
    executar(pasta, *verificar, ca_tsa, ca_tsa, codigo=1)
    executar(pasta, *verificar, ca_autor, ca_autor, codigo=1)
    print("OK: documento alterado, autor sem confiança e TSA sem confiança rejeitados")

    # RSA sem atributos CMS dá uma assinatura que também podemos obter com openssl dgst.
    executar(pasta, openssl, "cms", "-sign", "-binary", "-noattr", "-md", "sha256", "-in", documento, "-signer", autor, "-inkey", chave, "-outform", "DER", "-out", "outra.p7s")
    executar(pasta, openssl, "dgst", "-sha256", "-sign", chave, "-out", "valor-rsa.bin", documento)
    executar(pasta, programa, "pedir", "outra.p7s", "outro.tsq")
    executar(pasta, programa, "emitir", "outro.tsq", tsa, chave_tsa, "outro.tsr")
    executar(pasta, openssl, "ts", "-verify", "-data", "valor-rsa.bin", "-in", "outro.tsr", "-CAfile", ca_tsa)
    executar(pasta, programa, "verificar", documento, "outra.p7s", "outro.tsq", "outro.tsr", ca_autor, ca_tsa)
    saida = executar(pasta, programa, "verificar", documento, "outra.p7s", "pedido.tsq", "resposta.tsr", ca_autor, ca_tsa, codigo=1)
    if "O pedido não corresponde" not in saida:
        raise RuntimeError(saida)
    print("OK: timestamp confirma os bytes da assinatura RSA e rejeita a troca de assinaturas do mesmo documento")


def main():
    parser = argparse.ArgumentParser()
    programa = parser.add_mutually_exclusive_group(required=True)
    programa.add_argument("--probe", type=Path)
    programa.add_argument("--sigblock", type=Path)
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    pasta = args.output.resolve()
    os.umask(0o077)
    pasta.mkdir(parents=True, exist_ok=True)
    preparar_certificados(args.openssl, pasta)
    if args.probe:
        print(executar(pasta, args.probe.resolve(), "tsa.crt", "tsa.key", "ca.crt"), end="")
        verificar_ficheiros(args.openssl, pasta)
    else:
        preparar_certificados(args.openssl, pasta, "autor", "ca-autor")
        with TemporaryDirectory(dir=pasta) as temporaria:
            testar_cms(args.sigblock.resolve(), args.openssl, Path(temporaria), pasta)


if __name__ == "__main__":
    main()
