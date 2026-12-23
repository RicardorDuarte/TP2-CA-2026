# Initial protocol contract

Updated on 28 November 2026. This contract covers the CMS and timestamp flow, including registration and retrieval over HTTPS.

## Identifiers and encoding

The project uses UUID-derived OIDs under `2.25`. They identify this project's
local protocol and do not claim an assigned enterprise or standards namespace.

| Use | OID | Value |
| --- | --- | --- |
| Request DID-method extension | `2.25.195252295111424077969721123820404192886` | `projectledger` |
| Response DID extension | `2.25.339387055806657197191704617810563185164` | `did:projectledger:<id>` |
| Timestamp policy | `2.25.164869897702855823557493011832822309889` | ASN.1 object identifier in the request and `TSTInfo` policy fields. |

Both extensions are noncritical. Their X.509-style `extnValue` OCTET STRING
contains one DER-encoded ASN.1 `IA5String`. The shared helper requires an exact
OID and expected text, noncritical status, canonical DER, and no trailing bytes.
The constructor rejects empty and non-ASCII strings. The ledger validates its DID form and applies the body size limit described below.

The prototype accepts exactly one request extension: the method OID with value
`projectledger`. It rejects missing, duplicate, unknown, critical, or different
method extensions. Its callback emits exactly one response extension. Critical
and malformed-encoding rejection are implemented in the shared helper but are
not separately exercised by milestone 1's integration test.

## Prototype timestamp profile

- RFC 3161 request version 1, SHA-256 message imprint, random 128-bit nonce,
  explicit project policy, and `certReq=true`.
- Timestamp serial: random, positive, nonzero 128-bit integer. Collision is
  probabilistically negligible; no durable serial registry exists yet.
- The TSA sets `TSTInfo.genTime` from the default OpenSSL clock with whole-second precision.
- TSA signing and ESS certificate identification: SHA-256.
- Development TSA certificate: signed by a temporary test CA, critical
  `timeStamping` extended key usage and `digitalSignature` key usage.

The `sigblock` CLI writes a detached binary CMS SignedData object in DER (`.p7s`) with one signer. The timestamp request hashes the content octets of that signer's `SignerInfo.signature` field with SHA-256. The original timestamp-only regression test still uses fixture bytes.

The verifier takes the original document, CMS signature, saved timestamp request, timestamp response, and separate CA files for the signer and TSA. It verifies the CMS with OpenSSL's default S/MIME signing purpose, recomputes the signature imprint, checks the request profile, and verifies the response and its signed DID. The demo signer's certificate allows digital signatures and carries the emailProtection extended key usage.

The local issuer embeds the fixture `did:projectledger:0123456789abcdef0123456789abcdef`. The verifier reports local signature and timestamp validation. The ledger commands use a fresh DID per registration.

## OpenSSL callback constraint

The installed OpenSSL 3.5.7 invokes the extension callback with a null user-data
argument. The upstream implementation also explicitly passes `NULL` in
[`ts_RESP_process_extensions`](https://github.com/openssl/openssl/blob/openssl-3.5/crypto/ts/ts_rsp_sign.c).
The simplified prototype does not need callback user data: it reads `TSTInfo`
directly from the context argument and inserts the fixed test DID. No global
or thread-local state is used. The ledger callback reads the HTTPS configuration from the CLI process environment and receives the token fields from the OpenSSL context.

No OpenSSL source was copied into the implementation; the linked source was
consulted to understand the observed callback behavior.

## Ledger API

The HTTPS server uses libmicrohttpd and listens on IPv4 loopback. The client uses libcurl with a five-second timeout per request and verifies the configured ledger CA and the hostname `localhost`. Both require TLS 1.2 or later. The DID selects an identifier at this endpoint.

| Operation | Request | Success |
| --- | --- | --- |
| `POST /evidence` | JSON object with `serial`, `policy`, `algorithm`, `digest`, `genTime`. The TLS-protected Authorization header carries the TSA's bearer credential. | HTTP 201 and the complete ledger record. |
| `GET /evidence?did=...` | DID with the prefix `did:projectledger:` and exactly 32 lowercase hex characters. | HTTP 200 and the same ledger record. An unknown identifier gives 404. |

The serial is the uppercase hexadecimal encoding of the project's 128-bit serial. The digest is 64 lowercase hex characters, the algorithm is `sha256`, and the policy is the project OID. The service assigns the DID and adds `tsa` (certificate common name) and `tsaFingerprint` (SHA-256 of the configured TSA certificate in lowercase hex) to the five submitted fields. The write credential is mapped to that single configured TSA identity. Request bodies are limited to 4096 bytes.

Both operations return a JSON object with exactly two fields. The same object is stored in one file per DID. Section 4.4, item 7 distinguishes the two times as follows.

- `document` holds the eight fields of the DID document. For the signature timestamp, the verifier compares `document.genTime` with `genTime` in the TSA’s signed `TSTInfo`. The author’s CMS `signingTime` is irrelevant to this comparison.
- `registeredAt` is the generation time of the ledger record. The ledger reads its own clock on registration and returns the original value on every lookup. This metadata sits outside `document`. Sending it in a POST request results in HTTP 400.

Both dates are integer UTC epoch seconds. For this local deployment, the server and verifier require `0 <= registeredAt - document.genTime <= 5`. The five-second limit is a project choice. Verification compares the document with the signed token, the certificate that signed it, and the DID in its extension. An authenticated ledger is trusted for its registration time and storage integrity. Someone with direct access to the ledger directory is inside this trust boundary.

Publication uses a fully written temporary file, a non-overwriting hard link and filesystem sync. Signing or final confirmation can still fail after registration. Reads are public over authenticated HTTPS.

Legacy flat records are rejected on read (HTTP 500). Use a new directory for the demonstration.

The ledger accepts UTF-8 JSON objects in any field order, including escaped strings, and rejects missing, unknown or duplicate fields.

## Ledger-backed date

`verificar-ledger` exits with code 0 when the document signature, TSA token and ledger evidence all pass. If the OpenSSL timestamp verifier reports `TS_R_SIGNATURE_FAILURE`, the command can still confirm the ledger's `registeredAt` and exit with code 3. That OpenSSL error occurs at signature verification, after checking the TSA certificate chain, timestamping purpose and ESS certificate binding. [OpenSSL timestamp verification source](https://github.com/openssl/openssl/blob/openssl-3.5/crypto/ts/ts_rsp_verify.c)

The date confirmation requires a valid CMS signature, a matching request and response, and an authenticated ledger record that matches the DID, the TSA certificate fingerprint, the serial, the policy, the digest and the generation and registration time checks. This outcome applies to the project's tokens, which omit the optional `tsa` field in `TSTInfo`. Exit code 1 indicates that verification failed. The `verificar` command requires the TSA signature to pass.
