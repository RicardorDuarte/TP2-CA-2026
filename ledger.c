/* Ledger HTTPS local com registos JSON guardados em disco. */
#define _POSIX_C_SOURCE 200809L
#include "evidencia.h"
#include <microhttpd.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define BEARER "Bearer "
#define TAM_NOME_REGISTO (TAM_IDENTIFICADOR + sizeof(".json"))

typedef struct {
    X509 *tsa;
    char autorizacao[sizeof(BEARER) - 1 + TAM_SEGREDO];
} Ledger;

typedef struct {
    char json[LIMITE_JSON];
    size_t tamanho;
    int demasiado_grande;
} Publicacao;

static int campos_validos(const Evidencia *doc)
{
    if (strlen(doc->serial) != 32 || strspn(doc->serial, "0123456789ABCDEF") != 32)
        return 0;
    if (strlen(doc->digest) != 64 || strspn(doc->digest, "0123456789abcdef") != 64)
        return 0;
    return strcmp(doc->politica, OID_POLITICA) == 0 && strcmp(doc->algoritmo, "sha256") == 0;
}

/* link publica o ficheiro completo e falha se o identificador já existir. */
static int guardar(const char *json, size_t tamanho, const char *id)
{
    char temporario[] = ".registo-XXXXXX";
    int fd = mkstemp(temporario);
    if (fd < 0)
        return 0;
    int escrito = write(fd, json, tamanho) == (ssize_t)tamanho && fsync(fd) == 0;
    if (close(fd) != 0)
        escrito = 0;
    char nome[TAM_NOME_REGISTO];
    snprintf(nome, sizeof nome, "%.*s.json", TAM_IDENTIFICADOR, id);
    int publicado = escrito && link(temporario, nome) == 0;
    unlink(temporario);
    if (!publicado)
        return 0;
    int pasta = open(".", O_RDONLY);
    if (pasta < 0)
        return 0;
    int confirmado = fsync(pasta) == 0;
    close(pasta);
    return confirmado;
}

static int registar(const Publicacao *pedido, X509 *tsa, char *json)
{
    Registo registo = {0};
    Evidencia *doc = &registo.documento;
    if (!ler_publicacao(pedido->json, pedido->tamanho, doc) || !campos_validos(doc))
        return 400;
    registo.registado_em = time(NULL);
    if (!datas_validas(&registo))
        return 400;
    unsigned char aleatorio[TAM_IDENTIFICADOR / 2];
    if (RAND_bytes(aleatorio, sizeof aleatorio) != 1 || !identificar_tsa(doc, tsa))
        return 500;
    strcpy(doc->did, PREFIXO_DID);
    char *id = doc->did + strlen(PREFIXO_DID);
    hexadecimal(id, aleatorio, sizeof aleatorio);
    int tamanho = escrever_registo(&registo, json);
    return tamanho && guardar(json, (size_t)tamanho, id) ? 201 : 500;
}

static int consultar(const char *did, char *json)
{
    if (!did_valido(did))
        return 400;
    char nome[TAM_NOME_REGISTO];
    snprintf(nome, sizeof nome, "%.*s.json", TAM_IDENTIFICADOR, did + strlen(PREFIXO_DID));
    FILE *f = fopen(nome, "rb");
    if (!f)
        return errno == ENOENT ? 404 : 500;
    size_t n = fread(json, 1, LIMITE_JSON + 1, f);
    Registo registo;
    int valido = !ferror(f) && ler_registo(json, n, &registo);
    fclose(f);
    if (!valido)
        return 500;
    json[n] = 0;
    return 200;
}

static enum MHD_Result responder(struct MHD_Connection *ligacao, unsigned codigo, const char *json)
{
    if (codigo >= 400)
        json = "{}";
    struct MHD_Response *resposta = MHD_create_response_from_buffer(strlen(json), (void *)json, MHD_RESPMEM_MUST_COPY);
    if (!resposta)
        return MHD_NO;
    enum MHD_Result enviada = MHD_NO;
    if (MHD_add_response_header(resposta, "Content-Type", "application/json") == MHD_YES)
        enviada = MHD_queue_response(ligacao, codigo, resposta);
    MHD_destroy_response(resposta);
    return enviada;
}

static enum MHD_Result receber_publicacao(Ledger *ledger, struct MHD_Connection *ligacao, const char *dados, size_t *tamanho, void **estado)
{
    Publicacao *pedido = *estado;
    if (!pedido) {
        const char *token = MHD_lookup_connection_value(ligacao, MHD_HEADER_KIND, "Authorization");
        size_t comprimento_token = sizeof ledger->autorizacao - 1;
        if (!token || strlen(token) != comprimento_token || CRYPTO_memcmp(token, ledger->autorizacao, comprimento_token))
            return responder(ligacao, 403, NULL);
        const char *comprimento = MHD_lookup_connection_value(ligacao, MHD_HEADER_KIND, "Content-Length");
        if (comprimento && strtoull(comprimento, NULL, 10) > LIMITE_JSON)
            return responder(ligacao, 413, NULL);
        *estado = calloc(1, sizeof *pedido);
        return *estado ? MHD_YES : responder(ligacao, 500, NULL);
    }
    if (*tamanho) {
        if (*tamanho > sizeof pedido->json - pedido->tamanho)
            pedido->demasiado_grande = 1;
        if (!pedido->demasiado_grande) {
            memcpy(pedido->json + pedido->tamanho, dados, *tamanho);
            pedido->tamanho += *tamanho;
        }
        *tamanho = 0;
        return MHD_YES;
    }
    if (pedido->demasiado_grande)
        return responder(ligacao, 413, NULL);
    char json[LIMITE_JSON + 1];
    int codigo = registar(pedido, ledger->tsa, json);
    return responder(ligacao, codigo, json);
}

static enum MHD_Result atender(void *dados, struct MHD_Connection *ligacao, const char *url, const char *metodo, const char *versao, const char *corpo, size_t *tamanho, void **estado)
{
    (void)versao;
    if (strcmp(url, "/evidence"))
        return responder(ligacao, 404, NULL);
    if (!strcmp(metodo, "POST"))
        return receber_publicacao(dados, ligacao, corpo, tamanho, estado);
    if (strcmp(metodo, "GET"))
        return responder(ligacao, 405, NULL);
    const char *did = NULL;
    size_t comprimento = 0;
    if (MHD_lookup_connection_value_n(ligacao, MHD_GET_ARGUMENT_KIND, "did", 3, &did, &comprimento) != MHD_YES || comprimento != TAM_DID - 1)
        return responder(ligacao, 400, NULL);
    char json[LIMITE_JSON + 1];
    int codigo = consultar(did, json);
    return responder(ligacao, codigo, json);
}

static void libertar_pedido(void *dados, struct MHD_Connection *ligacao, void **estado, enum MHD_RequestTerminationCode codigo)
{
    (void)dados;
    (void)ligacao;
    (void)codigo;
    free(*estado);
    *estado = NULL;
}

static char *ler_pem(const char *nome)
{
    FILE *ficheiro = fopen(nome, "rb");
    if (!ficheiro)
        return NULL;
    char *pem = NULL;
    if (fseek(ficheiro, 0, SEEK_END) == 0) {
        long tamanho = ftell(ficheiro);
        if (tamanho > 0 && fseek(ficheiro, 0, SEEK_SET) == 0) {
            pem = malloc((size_t)tamanho + 1);
            if (pem && fread(pem, 1, (size_t)tamanho, ficheiro) == (size_t)tamanho)
                pem[tamanho] = '\0';
            else {
                free(pem);
                pem = NULL;
            }
        }
    }
    fclose(ficheiro);
    return pem;
}

static struct MHD_Daemon *iniciar_servidor(unsigned short porta, Ledger *ledger, const char *certificado, const char *chave)
{
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(porta), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    return MHD_start_daemon(MHD_USE_TLS | MHD_USE_INTERNAL_POLLING_THREAD | MHD_USE_ERROR_LOG, porta, NULL, NULL, atender, ledger,
        MHD_OPTION_SOCK_ADDR, (const struct sockaddr *)&local,
        MHD_OPTION_HTTPS_MEM_CERT, certificado,
        MHD_OPTION_HTTPS_MEM_KEY, chave,
        MHD_OPTION_HTTPS_PRIORITIES, "NORMAL:-VERS-TLS1.0:-VERS-TLS1.1",
        MHD_OPTION_CONNECTION_TIMEOUT, (unsigned int)PRAZO_SEGUNDOS,
        MHD_OPTION_NOTIFY_COMPLETED, libertar_pedido, NULL,
        MHD_OPTION_END);
}

int main(int argc, char **argv)
{
    if (argc != 7) {
        fprintf(stderr, "Uso: ledger porta pasta servidor.crt servidor.key tsa.crt segredo.txt\n");
        return 2;
    }
    char *fim;
    long porta = strtol(argv[1], &fim, 10);
    if (!*argv[1] || *fim || porta < 0 || porta > 65535)
        return 2;

    sigset_t sinais;
    sigemptyset(&sinais);
    sigaddset(&sinais, SIGINT);
    sigaddset(&sinais, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &sinais, NULL) != 0)
        return 1;

    Ledger ledger = {.tsa = TS_CONF_load_cert(argv[5]), .autorizacao = BEARER};
    char *certificado = ler_pem(argv[3]);
    char *chave = ler_pem(argv[4]);
    struct MHD_Daemon *servidor = NULL;
    if (ledger.tsa && certificado && chave && ler_segredo(argv[6], ledger.autorizacao + sizeof(BEARER) - 1) && chdir(argv[2]) == 0)
        servidor = iniciar_servidor((unsigned short)porta, &ledger, certificado, chave);
    const union MHD_DaemonInfo *info = servidor ? MHD_get_daemon_info(servidor, MHD_DAEMON_INFO_BIND_PORT) : NULL;
    int sinal;
    int resultado = 1;
    if (info) {
        printf("https://localhost:%u/evidence\n", (unsigned)info->port);
        fflush(stdout);
        resultado = sigwait(&sinais, &sinal) != 0;
    } else {
        fprintf(stderr, "Não foi possível iniciar o ledger HTTPS.\n");
        ERR_print_errors_fp(stderr);
    }
    if (servidor)
        MHD_stop_daemon(servidor);
    free(chave);
    free(certificado);
    X509_free(ledger.tsa);
    return resultado;
}
