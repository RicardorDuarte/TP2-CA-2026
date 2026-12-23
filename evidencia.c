#define _DEFAULT_SOURCE
#include "evidencia.h"
#include <openssl/bn.h>
#include <string.h>
#include <time.h>
#include <stdio.h>

void hexadecimal(char *saida, const unsigned char *dados, size_t tamanho)
{
    const char digitos[] = "0123456789abcdef";
    for (size_t i = 0; i < tamanho; i++) {
        *saida++ = digitos[dados[i] >> 4];
        *saida++ = digitos[dados[i] & 15];
    }
    *saida = '\0';
}

int did_valido(const char *did)
{
    if (!did || strlen(did) != TAM_DID - 1 || strncmp(did, PREFIXO_DID, sizeof(PREFIXO_DID) - 1))
        return 0;
    return strspn(did + sizeof(PREFIXO_DID) - 1, "0123456789abcdef") == TAM_IDENTIFICADOR;
}

int campos_token(TS_TST_INFO *info, Evidencia *doc)
{
    TS_MSG_IMPRINT *imprint = TS_TST_INFO_get_msg_imprint(info);
    const ASN1_OCTET_STRING *digest = TS_MSG_IMPRINT_get_msg(imprint);
    const ASN1_OBJECT *algoritmo;
    X509_ALGOR_get0(&algoritmo, NULL, NULL, TS_MSG_IMPRINT_get_algo(imprint));
    if (OBJ_obj2nid(algoritmo) != NID_sha256 || ASN1_STRING_length(digest) != 32)
        return 0;

    hexadecimal(doc->digest, ASN1_STRING_get0_data(digest), 32);
    int n = OBJ_obj2txt(doc->politica, sizeof doc->politica, TS_TST_INFO_get_policy_id(info), 1);
    struct tm utc;
    if (n <= 0 || n >= (int)sizeof doc->politica || !ASN1_TIME_to_tm(TS_TST_INFO_get_time(info), &utc))
        return 0;
    BIGNUM *numero = ASN1_INTEGER_to_BN(TS_TST_INFO_get_serial(info), NULL);
    char *serie = numero ? BN_bn2hex(numero) : NULL;
    BN_free(numero);
    if (!serie)
        return 0;
    int cabe = strlen(serie) < sizeof doc->serial;
    if (cabe)
        strcpy(doc->serial, serie);
    OPENSSL_free(serie);
    strcpy(doc->algoritmo, "sha256");
    doc->data_tsa = timegm(&utc);
    return cabe && doc->data_tsa >= 0;
}

int mesmo_token(const Evidencia *a, const Evidencia *b)
{
    return a->data_tsa == b->data_tsa && !strcmp(a->serial, b->serial) && !strcmp(a->politica, b->politica) && !strcmp(a->algoritmo, b->algoritmo) && !strcmp(a->digest, b->digest);
}

int identificar_tsa(Evidencia *doc, X509 *tsa)
{
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int n;
    if (!X509_digest(tsa, EVP_sha256(), digest, &n) || n != 32)
        return 0;
    hexadecimal(doc->fingerprint, digest, n);
    X509_NAME *sujeito = X509_get_subject_name(tsa);
    int indice = X509_NAME_get_index_by_NID(sujeito, NID_commonName, -1);
    if (indice < 0)
        return 0;
    ASN1_STRING *cn = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(sujeito, indice));
    unsigned char *utf8 = NULL;
    int tamanho = ASN1_STRING_to_UTF8(&utf8, cn);
    int valido = tamanho > 0 && tamanho <= 256 && !memchr(utf8, 0, tamanho);
    if (valido) {
        memcpy(doc->tsa, utf8, (size_t)tamanho);
        doc->tsa[tamanho] = 0;
    }
    OPENSSL_free(utf8);
    return valido;
}

int datas_validas(const Registo *registo)
{
    int64_t tsa = registo->documento.data_tsa;
    int64_t ledger = registo->registado_em;
    return tsa >= 0 && ledger >= tsa && ledger - tsa <= PRAZO_SEGUNDOS;
}

int ler_segredo(const char *ficheiro, char segredo[TAM_SEGREDO])
{
    FILE *f = ficheiro ? fopen(ficheiro, "rb") : NULL;
    if (!f)
        return 0;
    size_t n = fread(segredo, 1, TAM_SEGREDO - 1, f);
    segredo[n] = 0;
    int extra = fgetc(f);
    if (extra == '\n')
        extra = fgetc(f);
    int valido = n == TAM_SEGREDO - 1 && strspn(segredo, "0123456789abcdef") == n && extra == EOF && !ferror(f);
    fclose(f);
    return valido;
}
