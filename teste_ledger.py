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
import time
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
        inicio = int(time.time())
        executar(pasta, *emitir, "resposta.tsr")
        fim = int(time.time())
        registos = list(dados.glob("*.json"))
        exigir(len(registos) == 1, "um registo publicado antes da emissão")
        ficheiro = registos[0]
        registo = json.loads(ficheiro.read_bytes())
        exigir(set(registo) == {"registeredAt", "document"}, "data e documento separados no registo")
        doc = registo["document"]
        exigir(set(doc) == {"id", "tsa", "tsaFingerprint", "serial", "policy", "algorithm", "digest", "genTime"}, "documento DID com oito campos e sem data de registo")
        data = registo["registeredAt"]
        exigir(inicio <= data <= fim and 0 <= data - doc["genTime"] <= 5, "data atribuída pelo ledger durante a publicação")
        did = "did:projectledger:" + ficheiro.stem
        codigo, lido = api(porta, tls, "GET", "/evidence?did=" + did)
        exigir(codigo == 200 and registo == lido and doc["id"] == did, "DID recupera o documento persistido")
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
        exigir(f"{did} em {data}" in texto and "A assinatura da TSA falhou" in texto, "ledger confirma apenas a data de registo")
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
        pedido = {campo: doc[campo] for campo in ("serial", "policy", "algorithm", "digest", "genTime")}
        pedido["genTime"] = int(time.time())
        forjado = json.dumps({**pedido, "registeredAt": pedido["genTime"]})
        exigir(api(porta, tls, "POST", "/evidence", forjado, segredo)[0] == 400, "a TSA não pode definir registeredAt")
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
        caminho = "/evidence?did=" + did.replace(":", "%3A")
        exigir(api(porta, tls, "GET", caminho) == (200, registo), "DID codificado recupera a data original após reinício")
        inverso = dict(reversed(list(doc.items())))
        outro = json.dumps({"document": inverso, "registeredAt": data}, indent=2).replace("Sigblock tsa", r"Sigblock \u0074sa")
        ficheiro.write_text(outro)
        exigir(did in executar(pasta, *verificar), "outra ordem nos dois objetos, espaços e escape Unicode")

        invalidos = [
            json.dumps({**doc, "registeredAt": data}),
            json.dumps({"document": doc}),
            json.dumps({"document": {**doc, "registeredAt": data}, "registeredAt": data}),
            json.dumps({"document": doc, "registeredAt": str(data)}),
            outro[:-1] + ', "registeredAt": 1}',
            outro.replace('"serial":', '"serial": "duplicado", "serial":'),
            outro + " {}",
            outro + "\x00",
        ]
        for invalido in invalidos:
            ficheiro.write_bytes(invalido.encode())
            if api(porta, tls, "GET", caminho)[0] != 500:
                raise RuntimeError(f"Registo inválido aceite: {invalido}")
        print("OK: formato antigo, data ausente, interna ou inválida, duplicados e dados adicionais recusados")

        for campo, valor in [("digest", "0" * 64), ("serial", "F" * 32), ("policy", "1.2.3"), ("tsa", "Outra TSA"), ("tsaFingerprint", "1" * 64), ("id", "outro"), ("genTime", doc["genTime"] - 1)]:
            ficheiro.write_text(json.dumps({**registo, "document": {**doc, campo: valor}}))
            executar(pasta, *verificar, codigo=1)
            executar(pasta, *verificar_alterada, codigo=1)
        for diferenca in [-1, 0, 5, 6]:
            data_registo = doc["genTime"] + diferenca
            ficheiro.write_text(json.dumps({**registo, "registeredAt": data_registo}))
            if diferenca in (0, 5):
                executar(pasta, *verificar)
                texto = executar(pasta, *verificar_alterada, codigo=3)
                exigir(f"{did} em {data_registo}" in texto, "a confirmação usa a data de registo do ledger")
            else:
                executar(pasta, *verificar, codigo=1)
                executar(pasta, *verificar_alterada, codigo=1)
        ficheiro.write_text(json.dumps(registo))
        print("OK: campos adulterados e datas fora da janela recusados, limites 0 e 5 aceites")
        os.environ["SIGBLOCK_LEDGER_CA"] = str(certificados / "ca-autor.crt")
        executar(pasta, *verificar, codigo=1)
        executar(pasta, *verificar_alterada, codigo=1)
        os.environ["SIGBLOCK_LEDGER_CA"] = str(certificados / "ca-ledger.crt")

        pedido["serial"] = secrets.token_hex(16).upper()
        pedido["genTime"] = int(time.time())
        codigo, criado = api(porta, tls, "POST", "/evidence", json.dumps(pedido), segredo)
        exigir(codigo == 201 and set(criado) == {"registeredAt", "document"}, "POST devolve a data fora do documento DID")
        caminho = "/evidence?did=" + criado["document"]["id"]
        exigir(api(porta, tls, "GET", caminho) == (200, criado), "POST e GET devolvem o mesmo documento e a mesma data")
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
