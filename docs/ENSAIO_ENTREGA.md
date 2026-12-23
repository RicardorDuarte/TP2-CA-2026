# Ensaio da entrega numa instalação limpa

Usa Debian 13 numa máquina virtual ou em WSL. Faz o ensaio a partir de uma cópia nova do repositório. A compilação, os certificados de teste e os documentos da demonstração ficam em pastas temporárias.

## 1. Instalar, compilar e testar

```sh
sudo apt update
sudo apt install git build-essential cmake libssl-dev libcurl4-openssl-dev libmicrohttpd-dev python3 openssl

git clone https://github.com/RicardorDuarte/TP2-CA-2026.git
cd TP2-CA-2026

build=$(mktemp -d /tmp/tp2-ca-build.XXXXXX)
cmake -S . -B "$build" -DCMAKE_BUILD_TYPE=Release
cmake --build "$build"
ctest --test-dir "$build" --output-on-failure
printf 'Pasta de compilação: %s\n' "$build"
```

O CTest deve indicar **3 testes aprovados**.

| Teste | O que confirma |
| --- | --- |
| `tsa_extension_integration` | A TSA insere o DID antes de assinar e rejeita extensões inválidas. O OpenSSL deteta a alteração do DID assinado. |
| `assinatura_cms` | A assinatura destacada corresponde ao documento. O carimbo está ligado aos bytes da assinatura CMS. |
| `ledger_https` | Emissão, consulta do DID e verificação por HTTPS. Exercita também a persistência, a janela de datas, a confiança TLS e a confirmação da data quando a assinatura da TSA falha. |

Para ver os resultados individuais, corre `ctest --test-dir "$build" -V -R '^ledger_https$'` antes de iniciar a demonstração. O teste gera novos certificados e uma nova credencial de escrita a cada execução.

## 2. Demonstrar o fluxo completo

No primeiro terminal, inicia o ledger. A porta `0` pede uma porta livre. O servidor imprime o endereço e a porta quando estiver pronto.

```sh
certs="$build/test-artifacts/ledger"
registos=$(mktemp -d /tmp/tp2-ca-registos.XXXXXX)
"$build/ledger" 0 "$registos" "$certs/ledger.crt" "$certs/ledger.key" "$certs/tsa.crt" "$certs/segredo.txt"
```

No segundo terminal, indica a pasta de compilação e a porta anunciada. Em seguida, assina um documento, pede o carimbo à TSA e verifica o resultado.

```sh
printf 'Pasta de compilação: '
IFS= read -r build
printf 'Porta do ledger: '
IFS= read -r SIGBLOCK_LEDGER_PORTA
export SIGBLOCK_LEDGER_PORTA

certs="$build/test-artifacts/ledger"
programa="$build/sigblock"
demo=$(mktemp -d /tmp/tp2-ca-demo.XXXXXX)
export SIGBLOCK_LEDGER_CA="$certs/ca-ledger.crt"

printf 'Documento da demonstração\n' > "$demo/documento.txt"
"$programa" assinar "$demo/documento.txt" "$certs/autor.crt" "$certs/autor.key" "$demo/autor.p7s"
"$programa" pedir "$demo/autor.p7s" "$demo/pedido.tsq"
SIGBLOCK_LEDGER_SEGREDO="$certs/segredo.txt" "$programa" emitir-ledger "$demo/pedido.tsq" "$certs/tsa.crt" "$certs/tsa.key" "$demo/resposta.tsr"
"$programa" verificar-ledger "$demo/documento.txt" "$demo/autor.p7s" "$demo/pedido.tsq" "$demo/resposta.tsr" "$certs/ca-autor.crt" "$certs/ca.crt"
printf 'Código de saída: %s\n' "$?"
```

Espera-se o código `0`, o DID `did:projectledger:…` e a data do registo. No primeiro terminal, para o ledger com Ctrl+C e consulta o único registo criado na pasta nova.

```bash
python3 -m json.tool "$registos"/*.json
```

No segundo terminal, consulta o carimbo com `openssl ts -reply -in "$demo/resposta.tsr" -text`. Confirma que `document.genTime` corresponde à hora UTC do carimbo da TSA e que `registeredAt` aparece fora de `document`. A diferença entre o registo e o carimbo deve estar entre 0 e 5 segundos, inclusive. Os dois valores podem ser iguais.

Para demonstrar a persistência, volta a arrancar o ledger com a mesma pasta `registos`. Atualiza a porta no segundo terminal e repete `verificar-ledger` com os mesmos ficheiros. O DID e a data devem coincidir.

Altera uma cópia do documento e verifica-a com a assinatura original. O código esperado é `1`.

```sh
cp "$demo/documento.txt" "$demo/alterado.txt"
printf 'Alteração\n' >> "$demo/alterado.txt"
"$programa" verificar-ledger "$demo/alterado.txt" "$demo/autor.p7s" "$demo/pedido.tsq" "$demo/resposta.tsr" "$certs/ca-autor.crt" "$certs/ca.crt"
printf 'Código de saída: %s\n' "$?"
```

No teste `ledger_https`, a alteração da assinatura da TSA com a evidência intacta devolve `3` e confirma `registeredAt`. A alteração da evidência ou a indisponibilidade do ledger devolve `1`.

## 3. Preparar a entrega

- Guarda os resultados dos testes e da demonstração para o relatório.
- Inclui o código-fonte, o `CMakeLists.txt`, os testes e a documentação. Usa `git status --short` e `git ls-files` para confirmar os ficheiros. Mantém chaves, credenciais e artefactos de compilação nas pastas temporárias.
- Junta o relatório final, até 20 páginas. Identifica no relatório e no código qualquer trecho importado. Submete o código e o relatório no eLearning até **22 de dezembro de 2026**. [Enunciado](sigblock.pdf)
