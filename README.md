# Assinaturas digitais com validação distribuída de datas

Projeto de Criptografia Aplicada, em C com OpenSSL. Entrega: **22 de dezembro de
2026**, com código e relatório de até 20 páginas.

O executável `sigblock` assina um ficheiro com CMS, pede um timestamp sobre a assinatura e verifica os dois com os certificados de confiança indicados. Com o ledger HTTPS, a TSA regista a evidência antes de assinar e o verificador confirma o DID e os campos do registo. O modo local continua disponível para reproduzir as primeiras duas etapas.

## Ficheiros

Todo o código, testes e configuração de compilação ficam na raiz:

| Ficheiro | Função |
| --- | --- |
| `sigblock.c` | Comandos para assinar, pedir, emitir e verificar. |
| `CMakeLists.txt` | Compilação e execução dos testes. |
| `protocol.h` | Identificadores e interfaces das extensões DID. |
| `timestamp.c` | Extensões DID, pedidos, emissão e verificação do timestamp. |
| `testes.c` | Programa de demonstração e casos de teste. |
| `run_tsa_probe.py` | Gera certificados temporários e executa os testes. |
| `ledger.c` | Serviço HTTPS e armazenamento dos registos em disco. |
| `cliente_ledger.c` | Registo e consulta de evidência pela TSA e pelo verificador. |
| `evidencia.c`, `evidencia.h` | Campos do documento JSON, identidade da TSA e datas. |
| `registo_json.c` | Leitura e escrita dos campos do documento de evidência em C. |
| `teste_ledger.py` | Teste HTTPS em localhost, incluindo persistência e falhas. |
| `docs/` | Enunciado, plano, contrato do protocolo e resultados. |

## Ler o código

Começa por `criar_pedido`, `emitir_resposta` e `verificar_resposta`, em
`timestamp.c`. A primeira função calcula o digest dos dados. A segunda
valida o método pedido e insere o DID antes de assinar. A terceira verifica a
assinatura da TSA e compara a resposta com o pedido.

Em `testes.c`, a tabela de `testar_pedidos` descreve quatro pedidos inválidos.
Cada linha indica quantas extensões incluir, o OID e o valor. O teste prepara
uma cópia do pedido para cada linha e confirma que a TSA devolve uma rejeição
explícita sem token.

## Compilar e testar

Em Linux ou WSL, a assinatura CMS e o timestamp usam C11 e OpenSSL 3. O ledger usa libcurl no cliente e libmicrohttpd no servidor. Os testes usam Python 3 e o executável `openssl`. Em Debian ou Ubuntu, instala as dependências de base com:

```sh
sudo apt install build-essential cmake libssl-dev python3 openssl
```

Para ativar o ledger, que está incluído na compilação por omissão, instala também os cabeçalhos das duas bibliotecas HTTP.

```sh
sudo apt install libcurl4-openssl-dev libmicrohttpd-dev
```

Executa os comandos seguintes na raiz do projeto.

```sh
cmake -S . -B /tmp/ca-proj2-build -DCMAKE_BUILD_TYPE=Debug
cmake --build /tmp/ca-proj2-build
ctest --test-dir /tmp/ca-proj2-build --output-on-failure
```

Para compilar e testar apenas a assinatura e o timestamp local, acrescenta `-DCOM_LEDGER=OFF` à configuração do CMake. Para dispensar as dependências dos testes, acrescenta `-DBUILD_TESTING=OFF`.

Para ver cada verificação, usar `ctest --test-dir /tmp/ca-proj2-build -V`.
Os binários, certificados e resultados são gerados em `/tmp/ca-proj2-build`, fora
da pasta de entrega. Não é necessária uma pasta `build-sanitize`: os sanitizers
são ferramentas opcionais de diagnóstico durante o desenvolvimento.

## Experimentar com um documento

Depois de executar os testes, estes comandos usam os certificados de desenvolvimento gerados pelo teste `assinatura_cms`. Cada execução usa uma pasta nova. A chave do autor serve para assinar o documento e a chave da TSA serve para emitir o timestamp.

```sh
programa=/tmp/ca-proj2-build/sigblock
certs=/tmp/ca-proj2-build/test-artifacts/cms
demo=$(mktemp -d)
printf 'Documento de exemplo\n' > "$demo/documento.txt"
"$programa" assinar "$demo/documento.txt" "$certs/autor.crt" "$certs/autor.key" "$demo/assinatura.p7s"
"$programa" pedir "$demo/assinatura.p7s" "$demo/pedido.tsq"
"$programa" emitir "$demo/pedido.tsq" "$certs/tsa.crt" "$certs/tsa.key" "$demo/resposta.tsr"
"$programa" verificar "$demo/documento.txt" "$demo/assinatura.p7s" "$demo/pedido.tsq" "$demo/resposta.tsr" "$certs/ca-autor.crt" "$certs/ca.crt"
```

A assinatura destacada permite conservar o documento original. O comando `pedir` calcula SHA-256 sobre o campo `SignerInfo.signature`, que contém os bytes da assinatura. Na verificação, o programa volta a calcular esse digest e confere a resposta da TSA com o pedido guardado, incluindo o nonce. Os comandos de escrita requerem nomes de saída novos.

O teste usa duas assinaturas válidas sobre o mesmo documento para verificar que cada timestamp só corresponde à respetiva assinatura. Usa ainda `openssl cms` para verificar o documento e `openssl ts` para confirmar o timestamp com os bytes de uma assinatura RSA obtida por uma segunda via.

O código foi escrito para o projeto. As referências consultadas para esta etapa foram [CMS_sign](https://docs.openssl.org/3.0/man3/CMS_sign/), [CMS_verify](https://docs.openssl.org/3.0/man3/CMS_verify/) e o [apêndice A do RFC 3161](https://datatracker.ietf.org/doc/html/rfc3161#appendix-A).

## Verificar com o ledger HTTPS

Após os testes, o diretório `test-artifacts/ledger` da compilação contém certificados de demonstração e uma credencial de escrita. Os testes geram credenciais novas a cada execução. Para continuar a usar os mesmos registos, conserva também os certificados e a credencial correspondentes.

No primeiro terminal, inicia o serviço sobre uma pasta privada. O serviço anuncia o endereço quando estiver pronto. Para testar a persistência, usa Ctrl+C e volta a executar a última linha com a mesma pasta.

```sh
build=/tmp/ca-proj2-build
certs="$build/test-artifacts/ledger"
registos=$(mktemp -d)
"$build/ledger" 8443 "$registos" "$certs/ledger.crt" "$certs/ledger.key" "$certs/tsa.crt" "$certs/segredo.txt"
```

No segundo terminal, cria e verifica um documento. A credencial de escrita é entregue apenas ao processo que emite o timestamp. A leitura requer a CA do ledger e o cliente verifica o nome `localhost` no certificado do servidor.

```sh
build=/tmp/ca-proj2-build
certs="$build/test-artifacts/ledger"
programa="$build/sigblock"
demo=$(mktemp -d)
export SIGBLOCK_LEDGER_PORTA=8443
export SIGBLOCK_LEDGER_CA="$certs/ca-ledger.crt"
printf 'Documento com registo HTTPS\n' > "$demo/documento"
"$programa" assinar "$demo/documento" "$certs/autor.crt" "$certs/autor.key" "$demo/autor.p7s"
"$programa" pedir "$demo/autor.p7s" "$demo/pedido.tsq"
SIGBLOCK_LEDGER_SEGREDO="$certs/segredo.txt" "$programa" emitir-ledger "$demo/pedido.tsq" "$certs/tsa.crt" "$certs/tsa.key" "$demo/resposta.tsr"
"$programa" verificar-ledger "$demo/documento" "$demo/autor.p7s" "$demo/pedido.tsq" "$demo/resposta.tsr" "$certs/ca-autor.crt" "$certs/ca.crt"
```

O último comando indica o DID e a data de registo do ledger. Cada ficheiro JSON contém o documento DID em `document` e, ao lado deste, a data `registeredAt`. A secção 4.4, ponto 7, distingue os dois instantes.

- A TSA fornece o carimbo da assinatura (*signature timestamp*). O verificador compara `document.genTime` com o instante indicado em `TSTInfo`.
- O ledger atribui `registeredAt` quando regista a evidência (*generation time*). Só o ledger pode definir esta data. O projeto admite um intervalo de 0 a 5 segundos entre o carimbo e o registo.

Usa uma pasta nova para o ensaio. Os ficheiros do formato anterior, com todos os campos ao mesmo nível, são incompatíveis com este formato.

| Código | Resultado |
| --- | --- |
| `0` | Assinatura do documento, carimbo temporal e evidência do ledger válidos. |
| `1` | Falha na verificação. |
| `2` | Erro de utilização. |
| `3` | A assinatura do carimbo temporal falhou. O ledger confirma que a assinatura do documento já existia na data de registo indicada. |

O resultado `3` aplica-se ao comando `verificar-ledger` e exige uma assinatura do documento válida, uma TSA de confiança, correspondência entre o pedido e a resposta e um registo coincidente obtido por HTTPS. A data reportada é `registeredAt`, em segundos UTC desde 1970.

As bibliotecas tratam as ligações, o TLS e as mensagens HTTP. O cliente usa a CA indicada e verifica o nome `localhost`. [Documentação de libcurl](https://curl.se/libcurl/c/curl_easy_setopt.html) e [manual de libmicrohttpd](https://www.gnu.org/software/libmicrohttpd/manual/libmicrohttpd.pdf).

## Documentação

- [Ensaio da entrega numa instalação limpa](docs/ENSAIO_ENTREGA.md)
- [Enunciado](docs/sigblock.pdf)
- [Plano do projeto](docs/PROJECT_PLAN.md)
- [Contrato inicial do protocolo](docs/PROTOCOL.md)
- [Resultados da etapa 1](docs/MILESTONE_01.md)
