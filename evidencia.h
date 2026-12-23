#ifndef EVIDENCIA_H
#define EVIDENCIA_H

#include "protocol.h"
#include <stdint.h>

#define PREFIXO_DID "did:projectledger:"
#define TAM_IDENTIFICADOR 32
#define TAM_DID (sizeof(PREFIXO_DID) + TAM_IDENTIFICADOR)
#define LIMITE_JSON 4096
#define PRAZO_SEGUNDOS 5
#define TAM_SEGREDO 65

typedef struct {
    char serial[33], politica[128], algoritmo[16], digest[65];
    int64_t data_tsa;
    char did[TAM_DID], tsa[257], fingerprint[65];
} Evidencia;

/* O ledger atribui a data de registo fora do documento DID. */
typedef struct {
    int64_t registado_em;
    Evidencia documento;
} Registo;

int did_valido(const char *did);
void hexadecimal(char *saida, const unsigned char *dados, size_t tamanho);
int ler_publicacao(const char *json, size_t tamanho, Evidencia *campos);
int escrever_publicacao(const Evidencia *campos, char json[LIMITE_JSON + 1]);
int ler_registo(const char *json, size_t tamanho, Registo *registo);
int escrever_registo(const Registo *registo, char json[LIMITE_JSON + 1]);
int campos_token(TS_TST_INFO *info, Evidencia *doc);
int mesmo_token(const Evidencia *a, const Evidencia *b);
int identificar_tsa(Evidencia *doc, X509 *tsa);
int datas_validas(const Registo *registo);
int ler_segredo(const char *ficheiro, char segredo[TAM_SEGREDO]);

int inserir_did_ledger(TS_RESP_CTX *contexto, X509_EXTENSION *metodo, void *dados);
int confirmar_ledger(TS_RESP *resposta);
#endif
