# Milestone 1 — signed DID timestamp prototype

Completed on 27 November 2026.

## Delivered

- C11/CMake project linking OpenSSL Crypto 3.0 or later, with compiler warnings
  treated as errors on GCC/Clang.
- Shared creation and exact validation of DER IA5String extensions.
- C prototype that creates an RFC 3161 request, inserts a fixture DID into
  `TSTInfo` in the extension callback, signs the token, and verifies it.
- Automated, local integration runner generating a temporary CA/TSA key pair
  and short-lived certificates; no credentials are stored in source files.
- DER request, valid response, tampered response, and readable response dump in
  the external build output, outside the submission folder.

## Observed results

One CTest integration suite passed. It exercises the following behavior:

| Scenario | Expected | Observed |
| --- | --- | --- |
| Supported request | Callback inserts the DID before signing, with the TSA's `genTime` and serial available. | Passed. |
| Read signed DID | Recover exactly the fixture DID. | Passed. |
| Valid response | Accept TSA trust/signature and matching version, policy, imprint, and nonce. | Passed. |
| Untrusted TSA | Reject against an empty trust store. | Passed. |
| DID changed in serialized signed content | Token still parses but TSA signature validation fails. | Passed. |
| Different request nonce | Reject response. | Passed. |
| Different message imprint | Reject response. | Passed. |
| Duplicate method extension | Reject before signing. | Passed. |
| Missing method extension | Reject before signing. | Passed. |
| Unsupported method value | Reject before signing. | Passed. |
| Unexpected request extension OID | Reject before signing. | Passed. |
| Independent `openssl ts -verify` | Accept serialized original response. | Passed. |
| Independent verification of modified DID | Reject with a digest failure. | Passed. |

The initial version passed both the Debug suite and an
AddressSanitizer/UndefinedBehaviorSanitizer build. No address or undefined-behavior findings were reported
after fixing the callback-context handling. LeakSanitizer could not run in this
restricted environment, so leak detection was disabled for that run; no claim of
a passed leak check is made.

## Reproduction

```sh
cmake -S . -B /tmp/ca-proj2-local -DCMAKE_BUILD_TYPE=Debug -DCOM_LEDGER=OFF
cmake --build /tmp/ca-proj2-local
ctest --test-dir /tmp/ca-proj2-local -V -R tsa_extension_integration
```

Sanitizers were used as an optional development check. They do not require a
separate source file or a directory in the submission. The generated
`build-sanitize` directory was removed when the project layout was simplified.
The commands above build and test without sanitizers.

All C source files, headers, test scripts, and build configuration now live in
the project root. Documentation lives in `docs/`. Generated files stay outside
the submission folder.

## Findings and limits

The main architectural uncertainty is resolved: a DID added by the OpenSSL
extension callback is covered by the timestamp signature. The callback user-data
limitation and the stateless callback are described in [PROTOCOL.md](PROTOCOL.md).

This milestone does not implement a ledger, HTTP services, original CMS document
signing, persistent serial management, registration timing, or the complete
verifier's ledger-backed outcome. The prototype has a fixture imprint and a
fixture DID. An invalid method extension produces a rejection response without a token. Only OpenSSL 3.5.7/GCC 14.2.0 was executed here; compatibility with
other OpenSSL 3.x versions remains untested.

## Next increment

Implement detached CMS signing and document verification, derive SHA-256 from
the actual `SignerInfo.signature` bytes, and connect that imprint to the proven
timestamp path. Test the original document and signature, changed document
bytes, and a mismatched signer trust anchor before moving on to HTTPS services.

## Organização do protótipo

O código do timestamp e das extensões DID está agora em `timestamp.c`.
O executável usa o `main` de `testes.c` e recebe os argumentos
`tsa.crt tsa.key ca.crt`. Cada teste de extensão cria um pedido independente e espera uma resposta
com estado `TS_STATUS_REJECTION` e sem token. Uma falha ao construir o pedido ou
a resposta faz falhar esse caso. Os testes do nonce e do digest alteram um único
campo e verificam a causa de rejeição indicada pelo OpenSSL.

O script `run_tsa_probe.py` prepara os certificados e confirma os ficheiros
escritos pelo programa com `openssl ts`.
