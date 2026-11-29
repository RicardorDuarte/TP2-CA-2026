/* Pedidos e respostas RFC 3161 com as extensões DID do projeto. */
#include "protocol.h"

#include <limits.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <string.h>

/* extnValue contém a codificação DER de uma IA5String. */
static ASN1_OCTET_STRING *codificar_texto(const char *texto)
{
    size_t tamanho = strlen(texto);
    if (tamanho == 0 || tamanho > INT_MAX)
        return NULL;
    for (size_t i = 0; i < tamanho; i++) {
        if ((unsigned char)texto[i] > 127)
            return NULL;
    }

    ASN1_IA5STRING *valor = ASN1_IA5STRING_new();
    ASN1_OCTET_STRING *der = NULL;
    if (valor && ASN1_STRING_set(valor, texto, (int)tamanho))
        der = ASN1_item_pack(valor, ASN1_ITEM_rptr(ASN1_IA5STRING), NULL);
    ASN1_IA5STRING_free(valor);
    return der;
}

X509_EXTENSION *criar_extensao(const char *oid, const char *texto)
{
    if (!oid || !texto)
        return NULL;
    ASN1_OBJECT *identificador = OBJ_txt2obj(oid, 1);
    ASN1_OCTET_STRING *conteudo = codificar_texto(texto);
    X509_EXTENSION *extensao = NULL;
    if (identificador && conteudo)
        extensao = X509_EXTENSION_create_by_OBJ(NULL, identificador, 0, conteudo);
    ASN1_OCTET_STRING_free(conteudo);
    ASN1_OBJECT_free(identificador);
    return extensao;
}

int comparar_extensao(X509_EXTENSION *extensao, const char *oid, const char *texto)
{
    if (!extensao || X509_EXTENSION_get_critical(extensao))
        return 0;

    /* Construir o valor esperado permite comparar os bytes DER diretamente.
     * Assim também rejeitamos codificações diferentes e bytes adicionais. */
    X509_EXTENSION *esperada = criar_extensao(oid, texto);
    if (!esperada)
        return 0;

    int igual = OBJ_cmp(X509_EXTENSION_get_object(extensao), X509_EXTENSION_get_object(esperada)) == 0 && ASN1_OCTET_STRING_cmp(X509_EXTENSION_get_data(extensao), X509_EXTENSION_get_data(esperada)) == 0;
    X509_EXTENSION_free(esperada);
    return igual;
}

int resposta_tem_did(TS_RESP *resposta, const char *did)
{
    TS_TST_INFO *info = TS_RESP_get_tst_info(resposta);
    return info && TS_TST_INFO_get_ext_count(info) == 1 && comparar_extensao(TS_TST_INFO_get_ext(info, 0), OID_DID, did);
}

static ASN1_INTEGER *numero_aleatorio(void)
{
    BIGNUM *numero = BN_new();
    ASN1_INTEGER *resultado = NULL;
    if (numero != NULL && BN_rand(numero, 128, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY))
        resultado = BN_to_ASN1_INTEGER(numero, NULL);
    BN_free(numero);
    return resultado;
}

/* O imprint identifica o algoritmo e contém o digest dos dados. Os dois
 * campos já pertencem ao pedido criado por TS_REQ_new(). */
static int definir_imprint(TS_REQ *pedido, const unsigned char *dados, size_t tamanho)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int tamanho_digest;
    if (!EVP_Digest(dados, tamanho, digest, &tamanho_digest, EVP_sha256(), NULL))
        return 0;

    TS_MSG_IMPRINT *imprint = TS_REQ_get_msg_imprint(pedido);
    X509_ALGOR *algoritmo = TS_MSG_IMPRINT_get_algo(imprint);

    if (!X509_ALGOR_set0(algoritmo, OBJ_nid2obj(NID_sha256), V_ASN1_NULL, NULL))
        return 0;
    return TS_MSG_IMPRINT_set_msg(imprint, digest, (int)tamanho_digest);
}

static int definir_opcoes(TS_REQ *pedido)
{
    ASN1_INTEGER *nonce = numero_aleatorio();
    ASN1_OBJECT *politica = OBJ_txt2obj(OID_POLITICA, 1);
    X509_EXTENSION *metodo = criar_extensao(OID_METODO, METODO_DID);

    /* Estas operações copiam os valores para o pedido. */
    int configurado = nonce && politica && metodo && TS_REQ_set_nonce(pedido, nonce) && TS_REQ_set_policy_id(pedido, politica) && TS_REQ_add_ext(pedido, metodo, -1);
    ASN1_INTEGER_free(nonce);
    ASN1_OBJECT_free(politica);
    X509_EXTENSION_free(metodo);
    return configurado;
}

TS_REQ *criar_pedido(const unsigned char *dados, size_t tamanho)
{
    TS_REQ *pedido = TS_REQ_new();
    if (!pedido)
        return NULL;

    if (!TS_REQ_set_version(pedido, 1) || !TS_REQ_set_cert_req(pedido, 1) || !definir_imprint(pedido, dados, tamanho) || !definir_opcoes(pedido)) {
        TS_REQ_free(pedido);
        return NULL;
    }
    return pedido;
}

static ASN1_INTEGER *gerar_serie(TS_RESP_CTX *contexto, void *dados)
{
    (void)contexto;
    (void)dados;
    return numero_aleatorio();
}

/* O OpenSSL chama esta função depois de atribuir a data e antes de assinar. */
static int inserir_did_local(TS_RESP_CTX *contexto, X509_EXTENSION *metodo, void *dados)
{
    (void)metodo;
    (void)dados;
    TS_TST_INFO *info = TS_RESP_CTX_get_tst_info(contexto);
    X509_EXTENSION *did = criar_extensao(OID_DID, DID_TESTE);
    int inserido = info && TS_TST_INFO_get_time(info) && TS_TST_INFO_get_serial(info) && did && TS_TST_INFO_add_ext(info, did, -1);
    X509_EXTENSION_free(did);
    if (!inserido) {
        TS_RESP_CTX_set_status_info(contexto, TS_STATUS_REJECTION, "Erro ao inserir DID");
        TS_RESP_CTX_add_failure_info(contexto, TS_INFO_SYSTEM_FAILURE);
    }
    return inserido;
}

static int configurar_tsa(TS_RESP_CTX *contexto, X509 *certificado, EVP_PKEY *chave, TS_extension_cb extensao)
{
    if (!TS_RESP_CTX_set_signer_cert(contexto, certificado) || !TS_RESP_CTX_set_signer_key(contexto, chave))
        return 0;

    const EVP_MD *sha256 = EVP_sha256();
    if (!TS_RESP_CTX_add_md(contexto, sha256) || !TS_RESP_CTX_set_signer_digest(contexto, sha256) || !TS_RESP_CTX_set_ess_cert_id_digest(contexto, sha256))
        return 0;

    TS_RESP_CTX_set_serial_cb(contexto, gerar_serie, NULL);
    TS_RESP_CTX_set_extension_cb(contexto, extensao, NULL);
    ASN1_OBJECT *politica = OBJ_txt2obj(OID_POLITICA, 1);
    int configurada = politica && TS_RESP_CTX_set_def_policy(contexto, politica);
    ASN1_OBJECT_free(politica);
    return configurada;
}

static TS_RESP *resposta_rejeitada(void)
{
    TS_RESP *resposta = TS_RESP_new();
    if (resposta == NULL)
        return NULL;
    if (!TS_STATUS_INFO_set_status(TS_RESP_get_status_info(resposta), TS_STATUS_REJECTION)) {
        TS_RESP_free(resposta);
        return NULL;
    }
    return resposta;
}

TS_RESP *emitir_resposta(TS_REQ *pedido, X509 *certificado, EVP_PKEY *chave, TS_extension_cb extensao)
{
    if (TS_REQ_get_ext_count(pedido) != 1 || !comparar_extensao(TS_REQ_get_ext(pedido, 0), OID_METODO, METODO_DID))
        return resposta_rejeitada();

    if (!extensao)
        extensao = inserir_did_local;
    /* O emissor do OpenSSL lê o pedido codificado em DER. */
    TS_RESP_CTX *contexto = TS_RESP_CTX_new();
    BIO *entrada = BIO_new(BIO_s_mem());
    TS_RESP *resposta = NULL;
    if (contexto && entrada && configurar_tsa(contexto, certificado, chave, extensao) && i2d_TS_REQ_bio(entrada, pedido))
        resposta = TS_RESP_create_response(contexto, entrada);
    BIO_free(entrada);
    TS_RESP_CTX_free(contexto);
    return resposta;
}

ResultadoTimestamp verificar_resposta(TS_REQ *pedido, TS_RESP *resposta, X509_STORE *confianca)
{
    PKCS7 *token = TS_RESP_get_token(resposta);
    TS_TST_INFO *info = TS_RESP_get_tst_info(resposta);
    if (!token || !info)
        return TIMESTAMP_INVALIDO;

    ERR_clear_error();
    int assinatura_valida = TS_RESP_verify_signature(token, NULL, confianca, NULL) == 1;
    if (!assinatura_valida) {
        unsigned long erro = ERR_peek_last_error();
        /* O OpenSSL só emite este erro depois de verificar o certificado e o vínculo ESS. */
        if (ERR_GET_LIB(erro) != ERR_LIB_TS || ERR_GET_REASON(erro) != TS_R_SIGNATURE_FAILURE)
            return TIMESTAMP_INVALIDO;
        /* A consulta ao ledger só se aplica a tokens do perfil local, sem campo tsa. */
        if (TS_TST_INFO_get_tsa(info))
            return TIMESTAMP_INVALIDO;
    }

    /* O contexto compara os campos do token com o pedido, incluindo o nonce. */
    TS_VERIFY_CTX *contexto = TS_REQ_to_TS_VERIFY_CTX(pedido, NULL);
    int corresponde = contexto && TS_RESP_verify_response(contexto, resposta) == 1;
    TS_VERIFY_CTX_free(contexto);
    if (!corresponde)
        return TIMESTAMP_INVALIDO;
    return assinatura_valida ? TIMESTAMP_VALIDO : TIMESTAMP_ASSINATURA_INVALIDA;
}
