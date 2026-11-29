#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <openssl/ts.h>

/* Identificadores locais do projeto. Não são OIDs de um protocolo oficial. */
#define OID_METODO "2.25.195252295111424077969721123820404192886"
#define OID_DID "2.25.339387055806657197191704617810563185164"
#define OID_POLITICA "2.25.164869897702855823557493011832822309889"
#define METODO_DID "projectledger"
#define DID_TESTE "did:projectledger:0123456789abcdef0123456789abcdef"

typedef enum {
    TIMESTAMP_INVALIDO,
    TIMESTAMP_VALIDO,
    TIMESTAMP_ASSINATURA_INVALIDA
} ResultadoTimestamp;

/* O texto fica guardado como uma IA5String (texto ASCII), codificada em DER. */
X509_EXTENSION *criar_extensao(const char *oid, const char *texto);

/* Devolve 1 se a extensão tiver exatamente o OID e o texto esperados. */
int comparar_extensao(X509_EXTENSION *extensao, const char *oid, const char *texto);

TS_REQ *criar_pedido(const unsigned char *dados, size_t tamanho);
/* Sem callback, a TSA insere o DID de teste. */
/* Pedido inválido: resposta com estado de rejeição. Erro interno: NULL. */
TS_RESP *emitir_resposta(TS_REQ *pedido, X509 *certificado, EVP_PKEY *chave, TS_extension_cb extensao);
ResultadoTimestamp verificar_resposta(TS_REQ *pedido, TS_RESP *resposta, X509_STORE *confianca);
int resposta_tem_did(TS_RESP *resposta, const char *did);

#endif
