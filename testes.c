/* Demonstração local com uma TSA e certificados de teste. */
#include "protocol.h"

#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

static long estado(TS_RESP *resposta)
{
    const TS_STATUS_INFO *info = TS_RESP_get_status_info(resposta);
    return ASN1_INTEGER_get(TS_STATUS_INFO_get0_status(info));
}

/* Cada caso começa com uma cópia do mesmo pedido válido. */
static TS_REQ *pedido_com_extensoes(TS_REQ *original, int quantidade, const char *oid, const char *texto)
{
    TS_REQ *copia = TS_REQ_dup(original);
    if (!copia)
        return NULL;
    X509_EXTENSION_free(TS_REQ_delete_ext(copia, 0));
    for (int i = 0; i < quantidade; i++) {
        X509_EXTENSION *extensao = criar_extensao(oid, texto);
        int inserida = extensao && TS_REQ_add_ext(copia, extensao, -1);
        X509_EXTENSION_free(extensao);
        if (!inserida) {
            TS_REQ_free(copia);
            return NULL;
        }
    }
    return copia;
}

/* Conta uma falha, mesmo que os outros casos do teste tenham passado. */
static int contar_falha(const char *caso, int passou)
{
    if (passou) {
        printf("OK: %s\n", caso);
    } else {
        fprintf(stderr, "FALHOU: %s\n", caso);
        ERR_print_errors_fp(stderr);
    }
    ERR_clear_error(); /* Cada teste começa com a sua própria fila de erros vazia. */
    return passou ? 0 : 1;
}

static int testar_pedidos(TS_REQ *original, X509 *certificado, EVP_PKEY *chave)
{
    const struct {
        const char *descricao;
        int quantidade;
        const char *oid;
        const char *texto;
    } casos[] = {
        {"pedido sem extensão",       0, NULL,       NULL},
        {"extensão duplicada",        2, OID_METODO, METODO_DID},
        {"método desconhecido",       1, OID_METODO, "outro"},
        {"OID inesperado no pedido",  1, OID_DID,    METODO_DID}
    };

    int falhas = 0;
    for (size_t i = 0; i < sizeof(casos) / sizeof(casos[0]); i++) {
        TS_REQ *pedido = pedido_com_extensoes(original, casos[i].quantidade, casos[i].oid, casos[i].texto);
        TS_RESP *resposta = NULL;
        if (pedido)
            resposta = emitir_resposta(pedido, certificado, chave, NULL);
        int rejeitado = resposta && estado(resposta) == TS_STATUS_REJECTION && TS_RESP_get_token(resposta) == NULL;
        falhas += contar_falha(casos[i].descricao, rejeitado);
        TS_RESP_free(resposta);
        TS_REQ_free(pedido);
    }
    return falhas;
}

/* Trocar apenas o último carácter do DID na resposta já assinada. */
static TS_RESP *alterar_did(TS_RESP *resposta)
{
    unsigned char *der = NULL;
    int tamanho = i2d_TS_RESP(resposta, &der);
    int posicao = -1;
    const int comprimento = (int)strlen(DID_TESTE);
    for (int i = 0; tamanho >= comprimento && i <= tamanho - comprimento; i++) {
        if (memcmp(der + i, DID_TESTE, comprimento) == 0) {
            if (posicao != -1) { /* O teste só é inequívoco quando o DID ocorre uma vez. */
                OPENSSL_free(der);
                return NULL;
            }
            posicao = i;
        }
    }

    TS_RESP *alterada = NULL;
    if (posicao >= 0) {
        der[posicao + comprimento - 1] = '0';
        const unsigned char *leitura = der;
        alterada = d2i_TS_RESP(NULL, &leitura, tamanho);
    }
    OPENSSL_free(der);
    return alterada;
}

static int testar_nonce(TS_REQ *original, TS_RESP *resposta, X509_STORE *ca)
{
    TS_REQ *copia = TS_REQ_dup(original);
    ASN1_INTEGER *nonce = ASN1_INTEGER_new();
    int rejeitado = 0;
    /* O nonce original tem 128 bits. O valor 7 é sempre diferente. */
    if (copia && nonce && ASN1_INTEGER_set(nonce, 7) && TS_REQ_set_nonce(copia, nonce)) {
        rejeitado = verificar_resposta(copia, resposta, ca) == TIMESTAMP_INVALIDO && ERR_GET_REASON(ERR_peek_last_error()) == TS_R_NONCE_MISMATCH;
    }
    ASN1_INTEGER_free(nonce);
    TS_REQ_free(copia);
    return rejeitado;
}

static int testar_digest(TS_REQ *original, TS_RESP *resposta, X509_STORE *ca)
{
    TS_REQ *copia = TS_REQ_dup(original);
    if (!copia)
        return 0;
    unsigned char outro_digest[32] = {0};
    TS_MSG_IMPRINT *imprint = TS_REQ_get_msg_imprint(copia);
    int rejeitado = 0;
    if (TS_MSG_IMPRINT_set_msg(imprint, outro_digest, sizeof(outro_digest))) {
        rejeitado = verificar_resposta(copia, resposta, ca) == TIMESTAMP_INVALIDO && ERR_GET_REASON(ERR_peek_last_error()) == TS_R_MESSAGE_IMPRINT_MISMATCH;
    }
    TS_REQ_free(copia);
    return rejeitado;
}

static int guardar_resposta(const char *nome, TS_RESP *resposta)
{
    FILE *ficheiro = fopen(nome, "wb");
    if (!ficheiro)
        return 0;
    int escrito = i2d_TS_RESP_fp(ficheiro, resposta);
    return fclose(ficheiro) == 0 && escrito == 1;
}

static int guardar_exemplos(TS_REQ *pedido, TS_RESP *resposta, TS_RESP *alterada)
{
    FILE *ficheiro = fopen("request.tsq", "wb");
    if (!ficheiro)
        return 0;
    int escrito = i2d_TS_REQ_fp(ficheiro, pedido);
    if (fclose(ficheiro) != 0 || escrito != 1)
        return 0;
    return guardar_resposta("response.tsr", resposta) && guardar_resposta("tampered.tsr", alterada);
}

static int testar_respostas(TS_REQ *pedido, TS_RESP *resposta, X509_STORE *ca)
{
    int falhas = contar_falha("validar timestamp", verificar_resposta(pedido, resposta, ca) == TIMESTAMP_VALIDO);
    falhas += contar_falha("ler DID assinado", resposta_tem_did(resposta, DID_TESTE));
    falhas += contar_falha("rejeitar nonce diferente", testar_nonce(pedido, resposta, ca));
    falhas += contar_falha("rejeitar digest diferente", testar_digest(pedido, resposta, ca));

    X509_STORE *sem_ca = X509_STORE_new();
    falhas += contar_falha("rejeitar TSA sem confiança", sem_ca && verificar_resposta(pedido, resposta, sem_ca) == TIMESTAMP_INVALIDO);
    X509_STORE_free(sem_ca);

    TS_RESP *alterada = alterar_did(resposta);
    const char *novo_did = "did:projectledger:0123456789abcdef0123456789abcde0";
    int adulteracao_detetada = alterada && resposta_tem_did(alterada, novo_did) && verificar_resposta(pedido, alterada, ca) == TIMESTAMP_ASSINATURA_INVALIDA;
    falhas += contar_falha("rejeitar alteração do DID", adulteracao_detetada);
    if (!falhas)
        falhas += contar_falha("guardar exemplos DER", guardar_exemplos(pedido, resposta, alterada));
    TS_RESP_free(alterada);
    return falhas;
}

static int executar_testes(X509 *certificado, EVP_PKEY *chave, X509_STORE *ca)
{
    const unsigned char dados[] = "prototype signature bytes, not a CMS artifact";
    TS_REQ *pedido = criar_pedido(dados, sizeof(dados) - 1);
    if (!pedido)
        return contar_falha("criar pedido", 0);

    int falhas = testar_pedidos(pedido, certificado, chave);
    TS_RESP *resposta = emitir_resposta(pedido, certificado, chave, NULL);
    if (resposta && estado(resposta) == TS_STATUS_GRANTED)
        falhas += testar_respostas(pedido, resposta, ca);
    else
        falhas += contar_falha("emitir timestamp válido", 0);

    TS_RESP_free(resposta);
    TS_REQ_free(pedido);
    return falhas;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "Uso: %s tsa.crt tsa.key ca.crt\n", argv[0]);
        return 1;
    }

    X509 *certificado = TS_CONF_load_cert(argv[1]);
    EVP_PKEY *chave = TS_CONF_load_key(argv[2], NULL);
    X509_STORE *ca = X509_STORE_new();
    int falhas = 1;
    if (certificado && chave && ca && X509_STORE_load_file(ca, argv[3]))
        falhas = executar_testes(certificado, chave, ca);
    else
        contar_falha("ler certificado, chave e CA", 0);
    X509_STORE_free(ca);
    EVP_PKEY_free(chave);
    X509_free(certificado);
    return falhas ? 1 : 0;
}
