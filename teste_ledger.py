"""Teste local com uma TSA, um ledger HTTPS e raízes de confiança distintas."""

import argparse
from contextlib import contextmanager
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
from tempfile import TemporaryDirectory

from run_tsa_probe import criar_ca, emitir_certificado, executar, preparar_certificados


@contextmanager
def servidor(binario, pasta, dados, nome="ledger"):
    comando = [binario, "0", dados, f"{nome}.crt", f"{nome}.key", "tsa.crt", "segredo.txt"]
    processo = subprocess.Popen(comando, cwd=pasta, stdout=subprocess.PIPE, text=True)
    try:
        linha = processo.stdout.readline().strip()
        if not linha.startswith("https://localhost:"):
            raise RuntimeError("O ledger não conseguiu iniciar")
        porta = int(linha.split(":")[-1].split("/")[0])
        os.environ["SIGBLOCK_LEDGER_PORTA"] = str(porta)
        yield porta
    finally:
        processo.terminate()
        processo.wait(timeout=5)
        processo.stdout.close()


def api(porta, tls, metodo, caminho, corpo=None, token=None):
    ligacao = http.client.HTTPSConnection("localhost", porta, context=tls, timeout=3)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        ligacao.request(metodo, caminho, corpo, headers)
        resposta = ligacao.getresponse()
        return resposta.status, json.loads(resposta.read())
    finally:
        ligacao.close()


def exigir(condicao, descricao):
    if not condicao:
        raise RuntimeError(descricao)
    print("OK:", descricao)


def testar(args, certificados, pasta):
    dados = pasta / "evidencia"
    dados.mkdir()
    (pasta / "documento").write_bytes(b"Documento para a prova de registo\x00")
    executar(pasta, args.sigblock, "assinar", "documento", certificados / "autor.crt", certificados / "autor.key", "autor.p7s")
    executar(pasta, args.sigblock, "pedir", "autor.p7s", "pedido.tsq")
    emitir = [args.sigblock, "emitir-ledger", "pedido.tsq", certificados / "tsa.crt", certificados / "tsa.key"]
    verificar = [args.sigblock, "verificar-ledger", "documento", "autor.p7s", "pedido.tsq", "resposta.tsr", certificados / "ca-autor.crt", certificados / "ca.crt"]
    verificar_alterada = verificar.copy()
    verificar_alterada[5] = "assinatura-tsa-alterada.tsr"
    os.environ["SIGBLOCK_LEDGER_CA"] = str(certificados / "ca-ledger.crt")
    os.environ["SIGBLOCK_LEDGER_SEGREDO"] = str(certificados / "segredo.txt")
    tls = ssl.create_default_context(cafile=os.environ["SIGBLOCK_LEDGER_CA"])

    with servidor(args.ledger, certificados, dados) as porta:
        executar(pasta, *emitir, "resposta.tsr")
        registos = list(dados.glob("*.json"))
        exigir(len(registos) == 1, "um registo publicado antes da emissão")
        ficheiro = registos[0]
        doc = json.loads(ficheiro.read_bytes())
        did = "did:projectledger:" + ficheiro.stem
        codigo, lido = api(porta, tls, "GET", "/evidence?did=" + did)
        exigir(codigo == 200 and doc == lido and doc["id"] == did, "DID recupera o documento persistido")
        tsa_der = ssl.PEM_cert_to_DER_cert((certificados / "tsa.crt").read_text())
        exigir(doc["tsaFingerprint"] == hashlib.sha256(tsa_der).hexdigest(), "identidade da TSA ligada ao certificado")
        exigir(did in executar(pasta, *verificar), "DID assinado confirmado na verificação completa")

        # Nesta resposta de teste, a assinatura RSA é o último campo.
        resposta = bytearray((pasta / "resposta.tsr").read_bytes())
        resposta[-1] ^= 1
        alterada = pasta / verificar_alterada[5]
        alterada.write_bytes(resposta)
        ver_ts = executar(pasta, args.openssl, "ts", "-verify", "-queryfile", "pedido.tsq", "-in", alterada, "-CAfile", certificados / "ca.crt", codigo=1)
        exigir("signature failure" in ver_ts.lower(), "OpenSSL deteta a falha na assinatura alterada")
        texto = executar(pasta, *verificar_alterada, codigo=3)
        exigir(f"{did} em {doc['registeredAt']}" in texto and "A assinatura da TSA falhou" in texto, "ledger confirma apenas a data de registo")
        executar(pasta, *verificar_alterada[:-1], certificados / "ca-autor.crt", codigo=1)
        executar(pasta, args.sigblock, "pedir", "autor.p7s", "outro-nonce.tsq")
        executar(pasta, *verificar_alterada[:4], "outro-nonce.tsq", *verificar_alterada[5:], codigo=1)
        original = (pasta / "documento").read_bytes()
        (pasta / "documento").write_bytes(original + b"!")
        executar(pasta, *verificar_alterada, codigo=1)
        (pasta / "documento").write_bytes(original)
        print("OK: a confirmação da data exige a confiança na TSA, o nonce e a assinatura do documento")

        codigo, _ = api(porta, tls, "GET", "/evidence?did=did:projectledger:" + "0" * 32)
        exigir(codigo == 404, "identificador desconhecido")
        codigo, _ = api(porta, tls, "GET", "/evidence?did=../segredo.txt")
        exigir(codigo == 400, "formato do DID recusado antes do acesso ao disco")
        exigir(api(porta, tls, "POST", "/evidence", "{}")[0] == 403, "escrita anónima recusada")
        segredo = (certificados / "segredo.txt").read_text().strip()
        exigir(api(porta, tls, "POST", "/evidence", '{"genTime":0}', segredo)[0] == 400, "pedido incompleto recusado")
        exigir(api(porta, tls, "POST", "/evidence", b" " * 4097, segredo)[0] == 413, "corpo acima de 4096 bytes recusado")
        blocos = iter([b" " * 4096, b" "])
        exigir(api(porta, tls, "POST", "/evidence", blocos, segredo)[0] == 413, "o mesmo limite aplica-se a pedidos em blocos")
        errado = pasta / "outro-segredo"
        errado.write_text(secrets.token_hex(32))
        os.environ["SIGBLOCK_LEDGER_SEGREDO"] = str(errado)
        executar(pasta, *emitir, "sem-token.tsr", codigo=1)
        exigir(not (pasta / "sem-token.tsr").exists() and list(dados.glob("*.json")) == registos, "credencial errada impede registo e emissão")

    executar(pasta, *verificar, codigo=1)
    executar(pasta, *verificar_alterada, codigo=1)
    os.environ["SIGBLOCK_LEDGER_SEGREDO"] = str(certificados / "segredo.txt")
    executar(pasta, *emitir, "offline.tsr", codigo=1)
    exigir(not (pasta / "offline.tsr").exists(), "ledger parado impede a emissão e a verificação")

    with servidor(args.ledger, certificados, dados) as porta:
        del os.environ["SIGBLOCK_LEDGER_SEGREDO"]
        exigir(did in executar(pasta, *verificar), "mesmo token válido após reinício, sem segredo de escrita")
        # A versão anterior aceitava a ordem livre e os escapes Unicode do JSON.
        antigo = json.dumps(dict(reversed(list(doc.items()))), indent=2).replace("Sigblock tsa", r"Sigblock \u0074sa")
        ficheiro.write_text(antigo)
        exigir(did in executar(pasta, *verificar), "registo com outra ordem, espaços e escape Unicode")
        caminho = "/evidence?did=" + did.replace(":", "%3A")
        exigir(api(porta, tls, "GET", caminho) == (200, doc), "consulta de DID com dois pontos codificados")
        for invalido in [antigo[:-1] + ', "serial": "duplicado"}', antigo + " {}", antigo + "\x00"]:
            ficheiro.write_bytes(invalido.encode())
            exigir(api(porta, tls, "GET", caminho)[0] == 500, "registo inválido em disco recusado")
        for campo, valor in [("digest", "0" * 64), ("serial", "F" * 32), ("policy", "1.2.3"), ("tsaFingerprint", "1" * 64), ("id", "outro"), ("genTime", doc["genTime"] - 1), ("registeredAt", doc["genTime"] - 1), ("registeredAt", doc["genTime"] + 6)]:
            ficheiro.write_text(json.dumps({**doc, campo: valor}))
            executar(pasta, *verificar, codigo=1)
            executar(pasta, *verificar_alterada, codigo=1)
        for diferenca in [0, 5]:
            data_registo = doc["genTime"] + diferenca
            ficheiro.write_text(json.dumps({**doc, "registeredAt": data_registo}))
            executar(pasta, *verificar)
            texto = executar(pasta, *verificar_alterada, codigo=3)
            exigir(f"{did} em {data_registo}" in texto, "a confirmação usa a data de registo do ledger")
        ficheiro.write_text(json.dumps(doc))
        print("OK: campos adulterados e datas fora da janela recusados, limites 0 e 5 aceites")
        os.environ["SIGBLOCK_LEDGER_CA"] = str(certificados / "ca-autor.crt")
        executar(pasta, *verificar, codigo=1)
        executar(pasta, *verificar_alterada, codigo=1)
        os.environ["SIGBLOCK_LEDGER_CA"] = str(certificados / "ca-ledger.crt")
    # A mesma credencial de escrita está associada a um único certificado TSA no ledger.
    preparar_certificados(args.openssl, pasta)
    os.environ["SIGBLOCK_LEDGER_SEGREDO"] = str(certificados / "segredo.txt")
    with servidor(args.ledger, certificados, dados):
        executar(pasta, args.sigblock, "emitir-ledger", "pedido.tsq", "tsa.crt", "tsa.key", "outra-tsa.tsr", codigo=1)
        exigir(not (pasta / "outra-tsa.tsr").exists(), "uma TSA com outra chave não obtém um token utilizável para esta identidade")
    with servidor(args.ledger, certificados, dados, "outro-host"):
        executar(pasta, *verificar, codigo=1)
    print("OK: CA incorreta e nome HTTPS incorreto recusados")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ledger", required=True, type=Path)
    parser.add_argument("--sigblock", required=True, type=Path)
    parser.add_argument("--openssl", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    pasta = args.output.resolve()
    pasta.mkdir(parents=True, exist_ok=True)
    preparar_certificados(args.openssl, pasta)
    preparar_certificados(args.openssl, pasta, "autor", "ca-autor")
    criar_ca(args.openssl, pasta, "ca-ledger")
    for nome, hostname, serie in [("ledger", "localhost", "2"), ("outro-host", "invalido.local", "3")]:
        extensoes = f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{hostname}\n"
        emitir_certificado(args.openssl, pasta, nome, "ca-ledger", hostname, extensoes, serie)
    (pasta / "segredo.txt").write_text(secrets.token_hex(32) + "\n")
    with TemporaryDirectory(dir=pasta) as temporaria:
        testar(args, pasta, Path(temporaria))


if __name__ == "__main__":
    main()
