// RCOM 2026/2027 - Lab 2, Parte 1
//
// Aplicação de download por FTP (RFC 959), com URL no formato do RFC 1738:
//     download ftp://[<user>:<password>@]<host>/<url-path>
// (aceita também <host>:<porta>, para testes com servidores noutra porta)
//
// Caso de uso único: ligar ao servidor, autenticar, entrar em modo passivo,
// descarregar o ficheiro indicado e guardá-lo no diretório atual. Em caso de
// falha, indica em que fase falhou e termina com um código diferente de 0.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define FTP_PORT      21
#define MAX_FIELD     512    // tamanho máximo de user, password, host e path
#define MAX_REPLY     1024   // tamanho máximo de uma linha de resposta
#define BUF_SIZE      4096   // bloco de leitura da ligação de dados

// Códigos de resposta FTP usados (RFC 959, secção 4.2)
#define FTP_READY          220   // serviço pronto, ao ligar
#define FTP_NEED_PASS      331   // utilizador aceite, falta a password
#define FTP_LOGGED_IN      230   // autenticação concluída
#define FTP_TYPE_OK        200   // comando TYPE aceite
#define FTP_PASSIVE        227   // modo passivo: resposta traz IP e porta
#define FTP_OPEN_DATA      150   // vai abrir a ligação de dados
#define FTP_DATA_ALREADY   125   // ligação de dados já aberta, transferência a começar
#define FTP_TRANSFER_OK    226   // transferência concluída, ligação de dados fechada

// Partes do URL
typedef struct {
    char user[MAX_FIELD];
    char password[MAX_FIELD];
    char host[MAX_FIELD];
    char path[MAX_FIELD];
    char filename[MAX_FIELD];  // último componente do path: nome do ficheiro guardado
    int port;                  // porta de controlo (21, salvo indicação host:porta)
    char ip[INET_ADDRSTRLEN];  // IP do host, obtido por DNS
} Url;

// Termina o programa indicando a fase em que falhou
static void fail(const char *phase, const char *detail)
{
    fprintf(stderr, "Falha na fase [%s]: %s\n", phase, detail);
    exit(EXIT_FAILURE);
}

////////////////////////////////////////////////
// URL (RFC 1738)
////////////////////////////////////////////////

// Descodifica %XX (ex.: "%40" -> '@'), para user/password/path com caracteres reservados
static void urlDecode(char *s)
{
    char *out = s;
    while (*s) {
        if (s[0] == '%' && isxdigit((unsigned char)s[1]) && isxdigit((unsigned char)s[2])) {
            char hex[3] = {s[1], s[2], '\0'};
            *out++ = (char)strtol(hex, NULL, 16);
            s += 3;
        } else {
            *out++ = *s++;
        }
    }
    *out = '\0';
}

// Copia [start, end) para dst, com limite de tamanho
static int copyField(char *dst, const char *start, const char *end)
{
    size_t len = (size_t)(end - start);
    if (len >= MAX_FIELD) return -1;
    memcpy(dst, start, len);
    dst[len] = '\0';
    return 0;
}

// Separa ftp://[user:password@]host/path nas suas partes.
// Sem credenciais usa o modo anónimo (user "anonymous", password qualquer).
static int parseUrl(const char *input, Url *url)
{
    const char *prefix = "ftp://";
    if (strncmp(input, prefix, strlen(prefix)) != 0) return -1;
    const char *p = input + strlen(prefix);

    // o path começa na primeira '/' depois do host
    const char *slash = strchr(p, '/');
    if (slash == NULL || slash[1] == '\0') return -1;

    // credenciais: o '@' tem de estar antes do path (procura o último, a password pode ter '@' codificado)
    const char *at = NULL;
    for (const char *c = p; c < slash; c++)
        if (*c == '@') at = c;

    if (at != NULL) {
        const char *colon = memchr(p, ':', (size_t)(at - p));
        if (colon == NULL) return -1;                          // formato exige user:password
        if (copyField(url->user, p, colon) < 0) return -1;
        if (copyField(url->password, colon + 1, at) < 0) return -1;
        p = at + 1;
    } else {
        strcpy(url->user, "anonymous");
        strcpy(url->password, "anonymous");
    }

    if (copyField(url->host, p, slash) < 0 || url->host[0] == '\0') return -1;

    // porta opcional (host:porta, RFC 1738); por omissão a 21
    url->port = FTP_PORT;
    char *portSep = strchr(url->host, ':');
    if (portSep != NULL) {
        *portSep = '\0';
        url->port = atoi(portSep + 1);
        if (url->port <= 0 || url->port > 65535 || url->host[0] == '\0') return -1;
    }
    // o path é enviado como absoluto ("/pub/teste.txt"): é assim que a página
    // "FTP Servers for Demo" indica os ficheiros (ex.: /var/ftp/pub/teste.txt no modo rcom)
    if (strlen(slash) >= MAX_FIELD) return -1;
    strcpy(url->path, slash);

    urlDecode(url->user);
    urlDecode(url->password);
    urlDecode(url->path);

    // nome do ficheiro = o que vem depois da última '/'
    const char *name = strrchr(url->path, '/');
    name = (name != NULL) ? name + 1 : url->path;
    if (name[0] == '\0') return -1;                            // o path é uma pasta, não um ficheiro
    strcpy(url->filename, name);
    return 0;
}

// DNS: obtém o IP do host com gethostbyname (baseado no getip.c)
static int resolveHost(Url *url)
{
    struct hostent *h = gethostbyname(url->host);
    if (h == NULL) return -1;
    strcpy(url->ip, inet_ntoa(*((struct in_addr *)h->h_addr)));
    return 0;
}

////////////////////////////////////////////////
// Sockets (baseado no clientTCP.c)
////////////////////////////////////////////////

// Abre uma ligação TCP a ip:port. Devolve o descritor ou -1.
static int connectTo(const char *ip, int port)
{
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(ip);   // endereço já em network byte order
    addr.sin_port = htons(port);            // porta convertida para network byte order

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

////////////////////////////////////////////////
// Ligação de controlo (porta 21)
////////////////////////////////////////////////

// Lê uma linha terminada em \n da ligação de controlo
static int readLine(FILE *ctrl, char *line)
{
    if (fgets(line, MAX_REPLY, ctrl) == NULL) return -1;
    printf("< %s", line);
    return 0;
}

// Lê uma resposta completa e devolve o código (3 dígitos).
// Resposta multi-linha (RFC 959, 4.2): a primeira linha é "xyz-texto" e termina
// na linha que começa por "xyz " (mesmo código seguido de espaço).
// A última linha fica em 'last', porque a resposta 227 traz lá o IP e a porta.
static int readReply(FILE *ctrl, char *last)
{
    char line[MAX_REPLY];
    if (readLine(ctrl, line) < 0) return -1;
    if (strlen(line) < 4 || !isdigit((unsigned char)line[0])) return -1;

    int code = atoi(line);
    if (line[3] == '-') {
        char end[5];
        snprintf(end, sizeof(end), "%.3s ", line);
        do {
            if (readLine(ctrl, line) < 0) return -1;
        } while (strncmp(line, end, 4) != 0);
    }
    if (last != NULL) strcpy(last, line);
    return code;
}

// Envia um comando terminado em CRLF, como o protocolo exige
static int sendCommand(int fd, const char *cmd, const char *arg)
{
    char msg[MAX_REPLY];
    int n = (arg != NULL) ? snprintf(msg, sizeof(msg), "%s %s\r\n", cmd, arg)
                          : snprintf(msg, sizeof(msg), "%s\r\n", cmd);
    if (n < 0 || n >= (int)sizeof(msg)) return -1;

    // a password não aparece no ecrã
    if (strcmp(cmd, "PASS") == 0) printf("> PASS ****\n");
    else printf("> %s", msg);

    return (write(fd, msg, (size_t)n) == n) ? 0 : -1;
}

// Autenticação: USER e, se o servidor pedir (331), PASS
static int login(int fd, FILE *ctrl, const Url *url)
{
    if (sendCommand(fd, "USER", url->user) < 0) return -1;
    int code = readReply(ctrl, NULL);
    if (code == FTP_NEED_PASS) {
        if (sendCommand(fd, "PASS", url->password) < 0) return -1;
        code = readReply(ctrl, NULL);
    }
    return (code == FTP_LOGGED_IN) ? 0 : -1;
}

// Modo passivo: o servidor responde "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)".
// O cliente liga-se a h1.h2.h3.h4 na porta p1*256 + p2.
static int enterPassive(int fd, FILE *ctrl, char *ip, int *port)
{
    char reply[MAX_REPLY];
    if (sendCommand(fd, "PASV", NULL) < 0) return -1;
    if (readReply(ctrl, reply) != FTP_PASSIVE) return -1;

    int h1, h2, h3, h4, p1, p2;
    char *open = strchr(reply, '(');
    if (open == NULL ||
        sscanf(open, "(%d,%d,%d,%d,%d,%d)", &h1, &h2, &h3, &h4, &p1, &p2) != 6)
        return -1;

    snprintf(ip, INET_ADDRSTRLEN, "%d.%d.%d.%d", h1, h2, h3, h4);
    *port = p1 * 256 + p2;
    return 0;
}

////////////////////////////////////////////////
// Ligação de dados
////////////////////////////////////////////////

// Lê tudo da ligação de dados até o servidor a fechar (EOF) e grava no ficheiro
static long receiveFile(int dataFd, const char *filename)
{
    FILE *out = fopen(filename, "wb");
    if (out == NULL) return -1;

    char buf[BUF_SIZE];
    long total = 0;
    ssize_t n;
    while ((n = read(dataFd, buf, sizeof(buf))) > 0) {
        if (fwrite(buf, 1, (size_t)n, out) != (size_t)n) {
            fclose(out);
            return -1;
        }
        total += n;
    }
    fclose(out);
    return (n < 0) ? -1 : total;
}

////////////////////////////////////////////////
// Programa principal
////////////////////////////////////////////////

int main(int argc, char *argv[])
{
    if (argc != 2) {
        fprintf(stderr, "Uso: %s ftp://[<user>:<password>@]<host>/<url-path>\n", argv[0]);
        return EXIT_FAILURE;
    }

    // 1. URL
    Url url;
    memset(&url, 0, sizeof(url));
    if (parseUrl(argv[1], &url) < 0)
        fail("URL", "formato esperado ftp://[<user>:<password>@]<host>/<url-path>");
    printf("Host: %s | Ficheiro: %s | Utilizador: %s\n", url.host, url.path, url.user);

    // 2. DNS
    if (resolveHost(&url) < 0) fail("DNS", "não foi possível resolver o nome do host");
    printf("IP do host: %s\n", url.ip);

    // 3. Ligação de controlo (porta 21); o servidor apresenta-se com 220
    int ctrlFd = connectTo(url.ip, url.port);
    if (ctrlFd < 0) fail("Ligação de controlo", "connect() falhou");
    FILE *ctrl = fdopen(ctrlFd, "r");   // leitura linha a linha das respostas
    if (ctrl == NULL) fail("Ligação de controlo", "fdopen() falhou");
    if (readReply(ctrl, NULL) != FTP_READY) fail("Ligação de controlo", "servidor não respondeu 220");

    // 4. Autenticação
    if (login(ctrlFd, ctrl, &url) < 0) fail("Autenticação", "USER/PASS rejeitados");

    // 5. Modo binário: o ficheiro é transferido byte a byte, sem conversões de fim de linha
    if (sendCommand(ctrlFd, "TYPE", "I") < 0 || readReply(ctrl, NULL) != FTP_TYPE_OK)
        fail("Modo binário", "TYPE I recusado");

    // 6. Modo passivo e ligação de dados (o cliente liga-se ao servidor)
    char dataIp[INET_ADDRSTRLEN];
    int dataPort;
    if (enterPassive(ctrlFd, ctrl, dataIp, &dataPort) < 0)
        fail("Modo passivo", "resposta 227 inválida");
    printf("Ligação de dados: %s:%d\n", dataIp, dataPort);
    int dataFd = connectTo(dataIp, dataPort);
    if (dataFd < 0) fail("Ligação de dados", "connect() falhou");

    // 7. Pedido do ficheiro: o servidor confirma com 150 (ou 125) e envia pela ligação de dados
    if (sendCommand(ctrlFd, "RETR", url.path) < 0) fail("Pedido do ficheiro", "envio do RETR falhou");
    int code = readReply(ctrl, NULL);
    if (code != FTP_OPEN_DATA && code != FTP_DATA_ALREADY)
        fail("Pedido do ficheiro", "ficheiro inexistente ou sem permissão");

    // 8. Transferência: o fim do ficheiro é indicado pelo fecho da ligação de dados
    long bytes = receiveFile(dataFd, url.filename);
    close(dataFd);
    if (bytes < 0) fail("Transferência", "erro a receber ou a gravar o ficheiro");

    // 9. O servidor confirma o fim da transferência com 226
    if (readReply(ctrl, NULL) != FTP_TRANSFER_OK)
        fail("Transferência", "servidor não confirmou a transferência (226)");

    // 10. Terminar a sessão
    sendCommand(ctrlFd, "QUIT", NULL);
    readReply(ctrl, NULL);
    fclose(ctrl);                        // fecha também ctrlFd

    printf("Download concluído: %s (%ld bytes)\n", url.filename, bytes);
    return EXIT_SUCCESS;
}
