# Digital signatures with distributed date validation

Applied Cryptography, Project 2. **Two people, C, due 22 December 2026.** Submit the source and a report of at most 20 pages through eLearning. The assignment brief is [sigblock.pdf](sigblock.pdf), especially §§2–5.

## Scope and decisions for the report

Recorded on 27 November 2026.

| Decision | Rationale and what to report |
| --- | --- |
| **One HTTPS ledger with JSON files** | §4.3 requires a custom service to register and retrieve evidence. §3.1 allows a local DID method, and §4.4 makes raw-ledger verification optional. Store one JSON file per DID in a local directory. The DID identifier gives the filename directly, and files persist across restarts. The API only creates and reads records. The verifier trusts the ledger operator and clock. The local demo runs the TSA and ledger on the same machine, so their timestamps share its system clock. |
| **C with OpenSSL and a command-line demo** | OpenSSL provides CMS signing and RFC 3161 request and response handling. Use detached `.p7s` signatures and DER `.tsr` responses. The project’s own client and verifier define the acceptance test for the custom extensions. Use CMake on Linux or WSL and keep the demo local. |
| **Timestamp the signature value** | Hash the original CMS `SignerInfo.signature` bytes with SHA-256. This follows RFC 3161 Appendix A and binds the evidence to that specific signature. The verifier also checks the original signature against the document and the configured signer trust. |
| **Use two UTC timestamps** | Treat the signature timestamp as the TSA token bound to the signature imprint. Its date is the token’s `genTime`. The ledger assigns `registeredAt` when it stores the record. Verify the signature imprint and match `genTime` to the evidence as separate checks. This interpretation keeps the signed CMS `signingTime` outside the timestamp protocol. |
| **Use one deadline for ledger registration** | Register the evidence synchronously during issuance. Use a shared five-second local registration limit for the TSA request and the verifier’s check of `registeredAt − genTime`. The registration must fall on or after `genTime`, with equality allowed at one-second resolution. Five seconds is the project’s local service deadline. |
| **Report full verification and ledger confirmation as distinct outcomes** | §2 calls for token validation, while §4.4 says the TSA signature check may fail. Report full verification when every check passes. If only the TSA signature check fails and the original signature, imprint, DID, and authenticated ledger evidence all pass, report that the signature existed by the ledger’s `registeredAt` and show that the TSA signature check failed. This uses one verifier flow and gives the reader the date supported by the ledger. |

The two-time interpretation and ledger-backed result are our readings of §4.4. Update this decision log if the instructor clarifies either point.

## Components and integration

1. **Signer.** Sign the file using OpenSSL CMS with a configured signer certificate. Hash the signature value and send an RFC 3161 request with the imprint, a nonce, and one custom extension for the local DID method. Check the response against the request before saving the `.p7s` and `.tsr` files.
2. **TSA.** Accept the supported imprint algorithm and extension values. Generate a unique serial and obtain `genTime` from the timestamp response context. Register evidence before signing and add the returned DID as a custom extension in `TSTInfo`. Use the TSA’s dedicated timestamping certificate. Return an error if registration fails. In the first week, prove that the OpenSSL extension callback can add the DID before signing and that the verifier can read it back.
3. **Ledger.** Implement `POST /evidence` and `GET /evidence?did=...` on a separate HTTPS service. Authenticate the TSA’s write credential over TLS and associate it with a configured TSA identity. Generate a random hex identifier for each DID. Save the document and ledger-assigned `registeredAt` in `evidence/<id>.json`. Publish complete files atomically and preserve existing files. On lookup, validate the DID and identifier before constructing the filename. The document holds the DID, TSA name and certificate fingerprint, TSA generation time, serial, imprint algorithm and digest, and policy. Return the document and its registration time. The client verifies the ledger certificate and hostname. Keep the resolver to a single configured HTTPS endpoint for `did:projectledger:<id>`.
4. **Verifier.** Check the trusted original signature, recompute the imprint, and check the TSA token signature and certificate. Read the DID, retrieve the evidence over HTTPS, and compare the DID, TSA identity, serial, policy, imprint, and `genTime`. Check the registration window. Print each check and the overall result.

The HTTPS server uses libmicrohttpd and the HTTPS client uses libcurl. The ledger reads and writes its fixed JSON schema in C. The local signature and timestamp commands can be built with OpenSSL 3 using `-DCOM_LEDGER=OFF`.

## Two-person work plan

| Target | Person A | Person B | Shared checkpoint |
| --- | --- | --- | --- |
| **21–27 Nov** | Build a detached CMS signing and verification example. | Prove DID insertion in an OpenSSL timestamp token and choose the HTTPS setup. | Agree on extension identifiers and encodings, the evidence schema, trust setup, and a sample file. |
| **28 Nov–4 Dec** | Build the signing CLI and request/response handling. | Build the TSA and persistent HTTPS ledger. | Sign one file and retrieve its registered evidence by DID. |
| **5–11 Dec** | Finish the verifier, including the result for ledger-backed date evidence. | Test request rejection, ledger access controls, persistence, and service failure handling. | Run the full demo and negative tests together. |
| **12–17 Dec** | Document the signing and verification flow and test results. | Document TSA issuance, ledger design, and trust assumptions. | Rehearse on a clean setup and review the report against the brief. |
| **18–22 Dec** | Review source attribution and packaging. | Review setup instructions and reproducibility. | Reserve time for fixes and submit through eLearning. |

## Demo and report checklist

- Demonstrate one clean run from the original file to four passing checks: document signature, TSA token, DID resolution, and ledger evidence. Restart the ledger and verify the same artifacts again to demonstrate persistence.
- Record expected and observed results for changed document bytes, a mismatched imprint, an unknown DID, an evidence field mismatch, and registration outside the accepted time window.
- Exercise the TSA signature failure case with matching ledger evidence and confirm that the result reports the ledger registration date. Also test an unavailable ledger, an untrusted ledger certificate, and a rejected ledger write. Both full verification and ledger confirmation require matching evidence.
- In the report, explain the data flow, trust assumptions, simplifications, and test results. Use short code snippets where they clarify the implementation. Identify any imported code both where it appears in the source and in the report, as required by §5.

## References

- [RFC 3161 timestamp protocol and signature timestamp example](https://datatracker.ietf.org/doc/html/rfc3161#appendix-A)
- [RFC 5652 CMS signer information](https://datatracker.ietf.org/doc/html/rfc5652#section-5.3)
- [W3C DID syntax](https://www.w3.org/TR/did-core/#did-syntax)
- [OpenSSL CMS signing](https://docs.openssl.org/3.0/man3/CMS_sign/) and [CMS verification](https://docs.openssl.org/3.0/man3/CMS_verify/)
- [OpenSSL timestamp handling](https://docs.openssl.org/3.0/man1/openssl-ts/) and [timestamp response implementation](https://github.com/openssl/openssl/blob/master/crypto/ts/ts_rsp_sign.c)
- [libcurl certificate hostname verification](https://curl.se/libcurl/c/CURLOPT_SSL_VERIFYHOST.html)
