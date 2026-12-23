/* A TSA envia cinco campos. O ledger devolve o documento DID e a data de registo. */
#include "evidencia.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void espacos(const char **p)
{
    *p += strspn(*p, " \t\r\n");
}

static int consumir(const char **p, char c)
{
    espacos(p);
    if (**p != c)
        return 0;
    (*p)++;
    return 1;
}

static int ler_hex4(const char **p)
{
    int valor = 0;
    for (int i = 0; i < 4; i++) {
        int c = (unsigned char)**p;
        const char *hex = "0123456789abcdef";
        if (c >= 'A' && c <= 'F')
            c += 'a' - 'A';
        const char *pos = strchr(hex, c);
        if (!c || !pos)
            return -1;
        valor = valor * 16 + (int)(pos - hex);
        (*p)++;
    }
    return valor;
}

/* Decodifica um escape Unicode, incluindo pares substitutos, para UTF-8. */
static size_t unicode(const char **p, unsigned char bytes[4])
{
    int c = ler_hex4(p);
    if (c >= 0xd800 && c <= 0xdbff) {
        if (strncmp(*p, "\\u", 2))
            return 0;
        *p += 2;
        int baixo = ler_hex4(p);
        if (baixo < 0xdc00 || baixo > 0xdfff)
            return 0;
        c = 0x10000 + (c - 0xd800) * 1024 + baixo - 0xdc00;
    }
    if (c <= 0 || (c >= 0xdc00 && c <= 0xdfff))
        return 0;
    size_t n = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    const unsigned char prefixos[] = {0, 0, 0xc0, 0xe0, 0xf0};
    for (size_t i = n - 1; i > 0; i--) {
        bytes[i] = 0x80 | (c & 63);
        c >>= 6;
    }
    bytes[0] = prefixos[n] | c;
    return n;
}

/* Valida o UTF-8 original. Os escapes Unicode são tratados por unicode(). */
static int utf8_valido(const unsigned char *p, size_t n)
{
    size_t i = 0;
    while (i < n) {
        unsigned char c = p[i++];
        if (c < 0x80)
            continue;
        if (c < 0xc2 || c > 0xf4)
            return 0;
        size_t restantes = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
        if (n - i < restantes)
            return 0;
        if ((c == 0xe0 && p[i] < 0xa0) || (c == 0xed && p[i] >= 0xa0) || (c == 0xf0 && p[i] < 0x90) || (c == 0xf4 && p[i] >= 0x90))
            return 0;
        while (restantes--) {
            if ((p[i++] & 0xc0) != 0x80)
                return 0;
        }
    }
    return 1;
}

static int ler_texto(const char **p, char *saida, size_t capacidade)
{
    if (!consumir(p, '"'))
        return 0;
    size_t usados = 0;
    while (**p != '"') {
        unsigned char c = (unsigned char)**p;
        if (c < 32)
            return 0;
        (*p)++;
        unsigned char bytes[4] = {c};
        size_t n = 1;
        if (c == '\\') {
            const char *escapes = "\"\\/bfnrt";
            const char *valores = "\"\\/\b\f\n\r\t";
            if (**p == 'u') {
                (*p)++;
                n = unicode(p, bytes);
            } else {
                const char *pos = strchr(escapes, **p);
                if (!**p || !pos)
                    return 0;
                bytes[0] = (unsigned char)valores[pos - escapes];
                (*p)++;
            }
        }
        if (!n || n > sizeof bytes || usados + n >= capacidade)
            return 0;
        for (size_t i = 0; i < n; i++)
            saida[usados++] = (char)bytes[i];
    }
    (*p)++;
    saida[usados] = 0;
    return 1;
}

static int ler_numero(const char **p, int64_t *numero)
{
    espacos(p);
    if (**p < '0' || **p > '9' || (**p == '0' && (*p)[1] >= '0' && (*p)[1] <= '9'))
        return 0;
    char *fim;
    errno = 0;
    intmax_t n = strtoimax(*p, &fim, 10);
    if (errno || n > INT64_MAX)
        return 0;
    *numero = n;
    *p = fim;
    return 1;
}

static int copiar_json(const char *json, size_t tamanho, char copia[LIMITE_JSON + 1])
{
    if (tamanho > LIMITE_JSON || memchr(json, 0, tamanho) || !utf8_valido((const unsigned char *)json, tamanho))
        return 0;
    memcpy(copia, json, tamanho);
    copia[tamanho] = 0;
    return 1;
}

static int ler_documento(const char **p, Evidencia *doc, int completo)
{
    if (!consumir(p, '{'))
        return 0;

    const struct {
        const char *nome;
        char *texto;
        size_t capacidade;
        int64_t *numero;
    } campos[] = {
        {"serial", doc->serial, sizeof doc->serial, NULL},
        {"policy", doc->politica, sizeof doc->politica, NULL},
        {"algorithm", doc->algoritmo, sizeof doc->algoritmo, NULL},
        {"digest", doc->digest, sizeof doc->digest, NULL},
        {"genTime", NULL, 0, &doc->data_tsa},
        {"id", doc->did, sizeof doc->did, NULL},
        {"tsa", doc->tsa, sizeof doc->tsa, NULL},
        {"tsaFingerprint", doc->fingerprint, sizeof doc->fingerprint, NULL}
    };
    int lido[sizeof campos / sizeof campos[0]] = {0};
    size_t total = completo ? sizeof lido / sizeof lido[0] : 5;
    for (size_t i = 0; i < total; i++) {
        char nome[32];
        if ((i && !consumir(p, ',')) || !ler_texto(p, nome, sizeof nome) || !consumir(p, ':'))
            return 0;
        size_t k = 0;
        while (k < total && strcmp(nome, campos[k].nome))
            k++;
        if (k == total || lido[k])
            return 0;
        lido[k] = 1;
        if (campos[k].numero) {
            if (!ler_numero(p, campos[k].numero))
                return 0;
        } else if (!ler_texto(p, campos[k].texto, campos[k].capacidade))
            return 0;
    }
    return consumir(p, '}');
}

int ler_publicacao(const char *json, size_t tamanho, Evidencia *campos)
{
    char copia[LIMITE_JSON + 1];
    const char *p = copia;
    if (!copiar_json(json, tamanho, copia) || !ler_documento(&p, campos, 0))
        return 0;
    espacos(&p);
    return *p == 0;
}

int ler_registo(const char *json, size_t tamanho, Registo *registo)
{
    char copia[LIMITE_JSON + 1];
    const char *p = copia;
    if (!copiar_json(json, tamanho, copia) || !consumir(&p, '{'))
        return 0;

    int tem_data = 0, tem_documento = 0;
    for (int i = 0; i < 2; i++) {
        char nome[32];
        if ((i && !consumir(&p, ',')) || !ler_texto(&p, nome, sizeof nome) || !consumir(&p, ':'))
            return 0;
        if (!strcmp(nome, "registeredAt") && !tem_data) {
            if (!ler_numero(&p, &registo->registado_em))
                return 0;
            tem_data = 1;
        } else if (!strcmp(nome, "document") && !tem_documento) {
            if (!ler_documento(&p, &registo->documento, 1))
                return 0;
            tem_documento = 1;
        } else {
            return 0;
        }
    }
    if (!consumir(&p, '}'))
        return 0;
    espacos(&p);
    return *p == 0;
}

/* Apenas o nome do certificado é texto livre. Os demais valores vêm do perfil. */
static void escapar_nome(const char *nome, char *saida)
{
    while (*nome) {
        unsigned char c = (unsigned char)*nome++;
        if (c < 32) {
            snprintf(saida, 7, "\\u%04x", (unsigned)c);
            saida += 6;
        } else {
            if (c == '"' || c == '\\')
                *saida++ = '\\';
            *saida++ = (char)c;
        }
    }
    *saida = 0;
}

int escrever_publicacao(const Evidencia *doc, char json[LIMITE_JSON + 1])
{
    int n = snprintf(json, LIMITE_JSON + 1, "{\"serial\":\"%s\",\"policy\":\"%s\",\"algorithm\":\"%s\",\"digest\":\"%s\",\"genTime\":%" PRId64 "}", doc->serial, doc->politica, doc->algoritmo, doc->digest, doc->data_tsa);
    return n > 0 && n <= LIMITE_JSON ? n : 0;
}

int escrever_registo(const Registo *registo, char json[LIMITE_JSON + 1])
{
    const Evidencia *doc = &registo->documento;
    char nome[6 * sizeof doc->tsa + 1];
    escapar_nome(doc->tsa, nome);
    int n = snprintf(json, LIMITE_JSON + 1, "{\"registeredAt\":%" PRId64 ",\"document\":{"
                     "\"id\":\"%s\",\"tsa\":\"%s\",\"tsaFingerprint\":\"%s\","
                     "\"serial\":\"%s\",\"policy\":\"%s\",\"algorithm\":\"%s\",\"digest\":\"%s\",\"genTime\":%" PRId64 "}}",
                     registo->registado_em, doc->did, nome, doc->fingerprint, doc->serial, doc->politica, doc->algoritmo, doc->digest, doc->data_tsa);
    return n > 0 && n <= LIMITE_JSON ? n : 0;
}
