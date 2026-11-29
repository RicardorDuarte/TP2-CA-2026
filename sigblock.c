/* Assinatura CMS e timestamp local. APIs consultadas: CMS_sign, CMS_verify
 * e RFC 3161, apêndice A (referências no README). */
#include "protocol.h"
#ifdef COM_LEDGER
#include "evidencia.h"
#endif

#include <openssl/cms.h>
#include <openssl/err.h>
#include <stdio.h>
#include <string.h>

enum { DATA_CONFIRMADA_PELO_LEDGER = 3 };

static X509_STORE *ler_ca(const char *nome)
{
    X509_STORE *ca = X509_STORE_new();
    if (ca && !X509_STORE_load_file(ca, nome)) {
        X509_STORE_free(ca);
        return NULL;
    }
    return ca;
}

static CMS_ContentInfo *ler_cms(const char *nome)
{
    BIO *entrada = BIO_new_file(nome, "rb");
    if (!entrada)
        return NULL;
    CMS_ContentInfo *cms = d2i_CMS_bio(entrada, NULL);
    char extra;
    if (BIO_read(entrada, &extra, 1) != 0) {
        CMS_ContentInfo_free(cms);
        cms = NULL;
    }
    BIO_free(entrada);
    return cms;
}

static TS_REQ *ler_pedido(const char *nome)
{
    FILE *entrada = fopen(nome, "rb");
    if (!entrada) {
        perror(nome);
        return NULL;
    }
    TS_REQ *pedido = d2i_TS_REQ_fp(entrada, NULL);
    if (fgetc(entrada) != EOF || ferror(entrada)) {
        TS_REQ_free(pedido);
        pedido = NULL;
    }
    fclose(entrada);
    return pedido;
}

static TS_RESP *ler_resposta(const char *nome)
{
    FILE *entrada = fopen(nome, "rb");
    if (!entrada) {
        perror(nome);
        return NULL;
    }
    TS_RESP *resposta = d2i_TS_RESP_fp(entrada, NULL);
    if (fgetc(entrada) != EOF || ferror(entrada)) {
        TS_RESP_free(resposta);
        resposta = NULL;
    }
    fclose(entrada);
    return resposta;
}

/* Criar apenas um ficheiro novo. Em caso de erro de escrita, remover a cópia incompleta. */
static int guardar_der(const char *nome, const unsigned char *der, int tamanho)
{
    if (tamanho <= 0)
        return 0;
    FILE *saida = fopen(nome, "wbx");
    if (!saida) {
        perror(nome);
        return 0;
    }
    size_t escrito = fwrite(der, 1, (size_t)tamanho, saida);
    if (fclose(saida) != 0 || escrito != (size_t)tamanho) {
        fprintf(stderr, "Erro ao escrever %s\n", nome);
        remove(nome);
        return 0;
    }
    return 1;
}

/* O protocolo usa exatamente um signatário. O valor pertence ao objeto CMS. */
static const ASN1_OCTET_STRING *valor_assinatura(CMS_ContentInfo *cms)
{
    if (!cms || OBJ_obj2nid(CMS_get0_type(cms)) != NID_pkcs7_signed || CMS_is_detached(cms) != 1)
        return NULL;
    STACK_OF(CMS_SignerInfo) *signatarios = CMS_get0_SignerInfos(cms);
    if (sk_CMS_SignerInfo_num(signatarios) != 1)
        return NULL;
    const ASN1_OCTET_STRING *valor = CMS_SignerInfo_get0_signature(sk_CMS_SignerInfo_value(signatarios, 0));
    if (!valor || ASN1_STRING_length(valor) <= 0)
        return NULL;
    return valor;
}

static int assinar(const char *documento, const char *certificado, const char *chave, const char *saida)
{
    BIO *entrada = BIO_new_file(documento, "rb");
    X509 *autor = TS_CONF_load_cert(certificado);
    EVP_PKEY *privada = TS_CONF_load_key(chave, NULL);
    CMS_ContentInfo *cms = NULL;
    if (entrada && autor && privada)
        cms = CMS_sign(autor, privada, NULL, entrada, CMS_BINARY | CMS_DETACHED);

    unsigned char *der = NULL;
    int tamanho = cms ? i2d_CMS_ContentInfo(cms, &der) : 0;
    int guardado = guardar_der(saida, der, tamanho);
    OPENSSL_free(der);
    CMS_ContentInfo_free(cms);
    EVP_PKEY_free(privada);
    X509_free(autor);
    BIO_free(entrada);
    return guardado;
}

static int pedir(const char *assinatura, const char *saida)
{
    CMS_ContentInfo *cms = ler_cms(assinatura);
    const ASN1_OCTET_STRING *valor = valor_assinatura(cms);
    TS_REQ *pedido = NULL;
    if (valor)
        pedido = criar_pedido(ASN1_STRING_get0_data(valor), (size_t)ASN1_STRING_length(valor));
    else
        fprintf(stderr, "Esperava uma assinatura CMS destacada com um signatário.\n");

    unsigned char *der = NULL;
    int tamanho = pedido ? i2d_TS_REQ(pedido, &der) : 0;
    int guardado = guardar_der(saida, der, tamanho);
    OPENSSL_free(der);
    TS_REQ_free(pedido);
    CMS_ContentInfo_free(cms);
    return guardado;
}

static int emitir(const char *nome_pedido, const char *certificado, const char *chave, const char *saida, int ledger)
{
    TS_extension_cb extensao = NULL;
#ifdef COM_LEDGER
    if (ledger)
        extensao = inserir_did_ledger;
#else
    (void)ledger;
#endif
    TS_REQ *pedido = ler_pedido(nome_pedido);
    X509 *tsa = TS_CONF_load_cert(certificado);
    EVP_PKEY *privada = TS_CONF_load_key(chave, NULL);
    TS_RESP *resposta = NULL;
    if (pedido && tsa && privada && X509_check_private_key(tsa, privada))
        resposta = emitir_resposta(pedido, tsa, privada, extensao);

    unsigned char *der = NULL;
    int tamanho = 0;
    if (!resposta || !TS_RESP_get_token(resposta))
        fprintf(stderr, "A TSA não emitiu um token para este pedido.\n");
#ifdef COM_LEDGER
    else if (ledger && !confirmar_ledger(resposta))
        fprintf(stderr, "O registo não corresponde ao token emitido pela TSA.\n");
#endif
    else
        tamanho = i2d_TS_RESP(resposta, &der);

    int guardado = guardar_der(saida, der, tamanho);
    OPENSSL_free(der);
    TS_RESP_free(resposta);
    EVP_PKEY_free(privada);
    X509_free(tsa);
    TS_REQ_free(pedido);
    return guardado;
}

/* O pedido guardado tem de apontar para os bytes da assinatura deste documento. */
static int pedido_da_assinatura(TS_REQ *pedido, const ASN1_OCTET_STRING *valor)
{
    if (TS_REQ_get_version(pedido) != 1 || !TS_REQ_get_nonce(pedido) || TS_REQ_get_ext_count(pedido) != 1)
        return 0;
    if (!comparar_extensao(TS_REQ_get_ext(pedido, 0), OID_METODO, METODO_DID))
        return 0;
    ASN1_OBJECT *politica = OBJ_txt2obj(OID_POLITICA, 1);
    const ASN1_OBJECT *recebida = TS_REQ_get_policy_id(pedido);
    int politica_correta = politica && recebida && OBJ_cmp(recebida, politica) == 0;
    ASN1_OBJECT_free(politica);
    if (!politica_correta)
        return 0;

    TS_MSG_IMPRINT *imprint = TS_REQ_get_msg_imprint(pedido);
    const ASN1_OBJECT *algoritmo;
    X509_ALGOR_get0(&algoritmo, NULL, NULL, TS_MSG_IMPRINT_get_algo(imprint));
    if (OBJ_obj2nid(algoritmo) != NID_sha256)
        return 0;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int tamanho;
    if (!EVP_Digest(ASN1_STRING_get0_data(valor), (size_t)ASN1_STRING_length(valor), digest, &tamanho, EVP_sha256(), NULL))
        return 0;
    const ASN1_OCTET_STRING *registado = TS_MSG_IMPRINT_get_msg(imprint);
    return ASN1_STRING_length(registado) == (int)tamanho && memcmp(digest, ASN1_STRING_get0_data(registado), tamanho) == 0;
}

static int validar(BIO *documento, CMS_ContentInfo *cms, TS_REQ *pedido, TS_RESP *resposta, X509_STORE *ca_autor, X509_STORE *ca_tsa, int ledger)
{
    const ASN1_OCTET_STRING *valor = valor_assinatura(cms);
    if (!valor || CMS_verify(cms, NULL, ca_autor, documento, NULL, CMS_BINARY) != 1) {
        fprintf(stderr, "Falhou a verificação do documento ou do certificado do autor.\n");
        return 1;
    }
    if (!pedido_da_assinatura(pedido, valor)) {
        fprintf(stderr, "O pedido não corresponde à assinatura ou ao perfil do projeto.\n");
        return 1;
    }
    ResultadoTimestamp timestamp = verificar_resposta(pedido, resposta, ca_tsa);
    if (timestamp == TIMESTAMP_INVALIDO || (!ledger && timestamp != TIMESTAMP_VALIDO)) {
        fprintf(stderr, "Falhou a verificação do timestamp da TSA.\n");
        return 1;
    }
#ifdef COM_LEDGER
    if (ledger) {
        if (!confirmar_ledger(resposta)) {
            fprintf(stderr, "A evidência do ledger não confirmou o timestamp.\n");
            return 1;
        }
        if (timestamp == TIMESTAMP_ASSINATURA_INVALIDA) {
            fprintf(stderr, "A assinatura da TSA falhou. A data confirmada vem do registo no ledger.\n");
            ERR_clear_error();
            return DATA_CONFIRMADA_PELO_LEDGER;
        }
        puts("Assinatura do documento, timestamp e evidência válidos.");
        return 0;
    }
#endif
    if (!resposta_tem_did(resposta, DID_TESTE)) {
        fprintf(stderr, "O token não contém o DID de teste esperado.\n");
        return 1;
    }
    puts("Assinatura do documento e timestamp local válidos. DID de teste confirmado.");
    return 0;
}

static int verificar(const char *documento, const char *assinatura, const char *nome_pedido, const char *nome_resposta, const char *raiz_autor, const char *raiz_tsa, int ledger)
{
    BIO *entrada = BIO_new_file(documento, "rb");
    CMS_ContentInfo *cms = ler_cms(assinatura);
    TS_REQ *pedido = ler_pedido(nome_pedido);
    TS_RESP *resposta = ler_resposta(nome_resposta);
    X509_STORE *ca_autor = ler_ca(raiz_autor);
    X509_STORE *ca_tsa = ler_ca(raiz_tsa);
    int codigo = 1;
    if (entrada && cms && pedido && resposta && ca_autor && ca_tsa)
        codigo = validar(entrada, cms, pedido, resposta, ca_autor, ca_tsa, ledger);
    else
        fprintf(stderr, "Erro ao ler o documento, os artefactos DER ou as raízes de confiança.\n");
    X509_STORE_free(ca_tsa);
    X509_STORE_free(ca_autor);
    TS_RESP_free(resposta);
    TS_REQ_free(pedido);
    CMS_ContentInfo_free(cms);
    BIO_free(entrada);
    return codigo;
}

int main(int argc, char **argv)
{
    const char *comando = argc > 1 ? argv[1] : "";
    int emitir_ledger = strcmp(comando, "emitir-ledger") == 0;
    int verificar_ledger = strcmp(comando, "verificar-ledger") == 0;
#ifndef COM_LEDGER
    if (emitir_ledger || verificar_ledger) {
        fputs("Esta compilação foi feita com COM_LEDGER=OFF.\n", stderr);
        return 2;
    }
#endif
    int codigo;
    if (argc == 6 && strcmp(comando, "assinar") == 0)
        codigo = assinar(argv[2], argv[3], argv[4], argv[5]) ? 0 : 1;
    else if (argc == 4 && strcmp(comando, "pedir") == 0)
        codigo = pedir(argv[2], argv[3]) ? 0 : 1;
    else if (argc == 6 && (strcmp(comando, "emitir") == 0 || emitir_ledger))
        codigo = emitir(argv[2], argv[3], argv[4], argv[5], emitir_ledger) ? 0 : 1;
    else if (argc == 8 && (strcmp(comando, "verificar") == 0 || verificar_ledger))
        codigo = verificar(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7], verificar_ledger);
    else {
        fputs("sigblock assinar documento autor.crt autor.key assinatura.p7s\n", stderr);
        fputs("sigblock pedir assinatura.p7s pedido.tsq\n", stderr);
        fputs("sigblock emitir pedido.tsq tsa.crt tsa.key resposta.tsr\n", stderr);
        fputs("sigblock verificar documento assinatura.p7s pedido.tsq resposta.tsr ca-autor.crt ca-tsa.crt\n", stderr);
#ifdef COM_LEDGER
        fputs("O modo HTTPS usa os comandos emitir-ledger e verificar-ledger.\n", stderr);
#endif
        return 2;
    }
    if (codigo == 1)
        ERR_print_errors_fp(stderr);
    return codigo;
}
