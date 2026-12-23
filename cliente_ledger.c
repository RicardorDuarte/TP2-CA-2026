/* Cliente HTTPS do ledger local. */
#include "evidencia.h"
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char json[LIMITE_JSON];
    size_t tamanho;
} Resposta;

static size_t receber(char *dados, size_t tamanho, size_t quantidade, void *destino)
{
    Resposta *resposta = destino;
    size_t n = tamanho * quantidade;
    if (n > sizeof resposta->json - resposta->tamanho)
        return 0;
    memcpy(resposta->json + resposta->tamanho, dados, n);
    resposta->tamanho += n;
    return n;
}

static int configurar_https(CURL *curl, const char *url, const char *ca, struct curl_slist *endereco, Resposta *resposta)
{
    return curl_easy_setopt(curl, CURLOPT_URL, url) == CURLE_OK
        && curl_easy_setopt(curl, CURLOPT_RESOLVE, endereco) == CURLE_OK
        && curl_easy_setopt(curl, CURLOPT_PROXY, "") == CURLE_OK
        && curl_easy_setopt(curl, CURLOPT_CAINFO, ca) == CURLE_OK
        && curl_easy_setopt(curl, CURLOPT_CAPATH, (char *)NULL) == CURLE_OK
        && curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L) == CURLE_OK
        && curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L) == CURLE_OK
        && curl_easy_setopt(curl, CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2) == CURLE_OK
        && curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)PRAZO_SEGUNDOS) == CURLE_OK
        && curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, receber) == CURLE_OK
        && curl_easy_setopt(curl, CURLOPT_WRITEDATA, resposta) == CURLE_OK;
}

static int contactar(const char *did, const Evidencia *campos, Registo *registo)
{
    const char *texto_porta = getenv("SIGBLOCK_LEDGER_PORTA");
    const char *ca = getenv("SIGBLOCK_LEDGER_CA");
    int porta = 0;
    if (texto_porta && strlen(texto_porta) <= 5 && texto_porta[strspn(texto_porta, "0123456789")] == '\0')
        porta = atoi(texto_porta);
    if (!ca || !*ca || porta < 1 || porta > 65535) {
        fprintf(stderr, "Configure SIGBLOCK_LEDGER_PORTA e SIGBLOCK_LEDGER_CA.\n");
        return 0;
    }
    char url[128], ip_local[32];
    snprintf(url, sizeof url, "https://localhost:%d/evidence%s%s", porta, did ? "?did=" : "", did ? did : "");
    snprintf(ip_local, sizeof ip_local, "localhost:%d:127.0.0.1", porta);
    char segredo[TAM_SEGREDO], json[LIMITE_JSON + 1];
    if (campos) {
        if (!ler_segredo(getenv("SIGBLOCK_LEDGER_SEGREDO"), segredo)) {
            fprintf(stderr, "Credencial de escrita do ledger em falta ou inválida.\n");
            return 0;
        }
        if (!escrever_publicacao(campos, json))
            return 0;
    }
    CURL *curl = curl_easy_init();
    struct curl_slist *endereco = curl_slist_append(NULL, ip_local);
    struct curl_slist *cabecalhos = NULL;
    Resposta resposta = {0};
    long codigo = 0;
    int pronto = curl && endereco && configurar_https(curl, url, ca, endereco, &resposta);
    if (pronto && campos) {
        cabecalhos = curl_slist_append(NULL, "Content-Type: application/json");
        pronto = cabecalhos && curl_easy_setopt(curl, CURLOPT_HTTPHEADER, cabecalhos) == CURLE_OK
            && curl_easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_BEARER) == CURLE_OK
            && curl_easy_setopt(curl, CURLOPT_XOAUTH2_BEARER, segredo) == CURLE_OK
            && curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json) == CURLE_OK;
    }
    CURLcode resultado = pronto ? curl_easy_perform(curl) : CURLE_FAILED_INIT;
    int recebido = resultado == CURLE_OK
        && curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &codigo) == CURLE_OK
        && codigo == (campos ? 201 : 200) && ler_registo(resposta.json, resposta.tamanho, registo);
    curl_easy_cleanup(curl);
    curl_slist_free_all(cabecalhos);
    curl_slist_free_all(endereco);
    if (resultado != CURLE_OK)
        fprintf(stderr, "Falhou o pedido HTTPS ao ledger (%s).\n", curl_easy_strerror(resultado));
    else if (!recebido)
        fprintf(stderr, "Resposta inesperada do ledger (HTTP %ld).\n", codigo);
    return recebido;
}

int inserir_did_ledger(TS_RESP_CTX *contexto, X509_EXTENSION *metodo, void *dados)
{
    (void)metodo;
    (void)dados;
    TS_TST_INFO *info = TS_RESP_CTX_get_tst_info(contexto);
    Evidencia campos = {0};
    Registo registo = {0};
    X509_EXTENSION *extensao = NULL;
    if (info && campos_token(info, &campos) && contactar(NULL, &campos, &registo) && did_valido(registo.documento.did) && datas_validas(&registo) && mesmo_token(&campos, &registo.documento))
        extensao = criar_extensao(OID_DID, registo.documento.did);
    int inserido = extensao && TS_TST_INFO_add_ext(info, extensao, -1);
    X509_EXTENSION_free(extensao);
    if (!inserido) {
        TS_RESP_CTX_set_status_info(contexto, TS_STATUS_REJECTION, "Falha no registo da evidencia");
        TS_RESP_CTX_add_failure_info(contexto, TS_INFO_SYSTEM_FAILURE);
    }
    return inserido;
}

static int extrair_did(TS_TST_INFO *info, char did[TAM_DID])
{
    if (!info || TS_TST_INFO_get_ext_count(info) != 1)
        return 0;
    X509_EXTENSION *ext = TS_TST_INFO_get_ext(info, 0);
    ASN1_OCTET_STRING *der = X509_EXTENSION_get_data(ext);
    const unsigned char *leitura = ASN1_STRING_get0_data(der);
    ASN1_IA5STRING *texto = d2i_ASN1_IA5STRING(NULL, &leitura, ASN1_STRING_length(der));
    int valido = texto && ASN1_STRING_length(texto) == (int)TAM_DID - 1;
    if (valido) {
        memcpy(did, ASN1_STRING_get0_data(texto), TAM_DID - 1);
        did[TAM_DID - 1] = 0;
        valido = did_valido(did) && comparar_extensao(ext, OID_DID, did);
    }
    ASN1_IA5STRING_free(texto);
    return valido;
}

/* Comparar o registo com o token acabado de emitir ou já verificado. */
int confirmar_ledger(TS_RESP *resposta)
{
    TS_TST_INFO *info = TS_RESP_get_tst_info(resposta);
    char did[TAM_DID];
    Registo registo = {0};
    Evidencia esperada = {0};
    const Evidencia *guardada = &registo.documento;
    if (!extrair_did(info, did) || !contactar(did, NULL, &registo))
        return 0;
    if (strcmp(did, guardada->did) || !datas_validas(&registo) || !campos_token(info, &esperada) || !mesmo_token(&esperada, guardada))
        return 0;
    STACK_OF(X509) *signatarios = PKCS7_get0_signers(TS_RESP_get_token(resposta), NULL, 0);
    int coincide = 0;
    if (sk_X509_num(signatarios) == 1 && identificar_tsa(&esperada, sk_X509_value(signatarios, 0)))
        coincide = !strcmp(esperada.tsa, guardada->tsa) && !strcmp(esperada.fingerprint, guardada->fingerprint);
    sk_X509_free(signatarios);
    if (coincide)
        printf("Ledger confirmou %s em %lld (segundos UTC desde 1970).\n", did, (long long)registo.registado_em);
    return coincide;
}
