/* HEADER AgentX subagent reopen when the master agent disconnects */

#if !defined(USING_AGENTX_SUBAGENT_MODULE) || \
    !defined(NETSNMP_TRANSPORT_UNIX_DOMAIN) || !defined(HAVE_FORK) || \
    !defined(HAVE_SYS_WAIT_H) || \
    defined(NETSNMP_FEATURE_REMOVE_AGENTX_ENABLE_SUBAGENT) || \
    defined(NETSNMP_FEATURE_REMOVE_LONG_INSTANCE) || \
    defined(NETSNMP_FEATURE_REMOVE_LOGGING_FILE) || \
    defined(NETSNMP_FEATURE_REMOVE_AGENT_CHECK_AND_PROCESS)
printf("1..0 # skip AgentX subagent, Unix domain or fork not available\n");
__did_plan = 1;
return 0;
#else
extern netsnmp_session *main_session;

#define NINSTANCES 3
/* Read @len bytes from @fd into @buf; @ok is 0 if the peer closed first. */
#define READ_ALL(fd, buf, len, ok)                                      \
    do {                                                                \
        size_t ra_n = 0;                                                \
        ssize_t r;                                                      \
        (ok) = 1;                                                       \
        while (ra_n < (size_t)(len)) {                                  \
            r = read((fd), (char *)(buf) + ra_n, (len) - ra_n);         \
            if (r <= 0) {                                               \
                (ok) = 0;                                               \
                break;                                                  \
            }                                                           \
            ra_n += r;                                                  \
        }                                                               \
    } while (0)
#define GET32(p, nbo)                                                   \
    ((nbo) ? ((u_int)(p)[0] << 24 | (u_int)(p)[1] << 16 |               \
              (u_int)(p)[2] << 8 | (u_int)(p)[3]) :                     \
             ((u_int)(p)[3] << 24 | (u_int)(p)[2] << 16 |               \
              (u_int)(p)[1] << 8 | (u_int)(p)[0]))
#define PUT32(p, v, nbo)                                                \
    do {                                                                \
        int k;                                                          \
        for (k = 0; k < 4; k++)                                         \
            (p)[(nbo) ? 3 - k : k] = (u_char)((v) >> (8 * k));          \
    } while (0)
#define MS_SINCE(now, then)                                             \
    (((now).tv_sec - (then).tv_sec) * 1000L +                           \
     ((now).tv_usec - (then).tv_usec) / 1000)
#define CHECK(isok, description)                                        \
    do {                                                                \
        int c_ok = (isok);                                              \
        OK(c_ok, description);                                          \
        failed |= !c_ok;                                                \
    } while (0)

static oid      instance_oid[] = { 1, 3, 6, 1, 4, 1, 99999, 123, 0, 0 };
static long     value[NINSTANCES];
char            sock_path[64], log_path[64], seen[16], line[256];
netsnmp_transport *listener;
netsnmp_subtree *s;
FILE           *f;
pid_t           pid = -1;
struct timeval  t_start, t_done, t_now, t_zero;
fd_set          rfds;
int             pipefd[2] = { -1, -1 }, i, attached_while_away = 0;
int             reopen_warnings = 0, disconnects = 0, done = 0, failed = 0;
int             status = 0;
size_t          nseen = 0;
ssize_t         n;

SOCK_STARTUP;
#ifdef SIGPIPE
signal(SIGPIPE, SIG_IGN);
#endif

snprintf(sock_path, sizeof(sock_path), "/tmp/T123agentx-%d",
         (int) getpid());
snprintf(log_path, sizeof(log_path), "/tmp/T123agentx-%d.log",
         (int) getpid());

snmp_enable_filelog(log_path, 0);
netsnmp_enable_subagent();
netsnmp_ds_set_boolean(NETSNMP_DS_APPLICATION_ID,
                       NETSNMP_DS_AGENT_NO_CONNECTION_WARNINGS, 1);
netsnmp_ds_set_string(NETSNMP_DS_APPLICATION_ID, NETSNMP_DS_AGENT_X_SOCKET,
                      sock_path);
init_agent("snmpd");
netsnmp_ds_set_int(NETSNMP_DS_APPLICATION_ID,
                   NETSNMP_DS_AGENT_AGENTX_PING_INTERVAL, 1);
/* No master agent yet: this registers the reopen alarm. */
init_snmp("snmpd");

for (i = 0; i < NINSTANCES; i++) {
    instance_oid[8] = i + 1;
    netsnmp_register_long_instance("T123", instance_oid,
                                   OID_LENGTH(instance_oid), &value[i], NULL);
}

listener = netsnmp_transport_open_server("agentx", sock_path);
CHECK(listener != NULL && pipe(pipefd) == 0, "fake master agent listening");
if (failed)
    goto out;

pid = fork();
if (pid == 0) {
    /*
     * The fake master agent. It closes the first connection when it gets
     * the Open PDU, and the second one when it gets the Register PDU of
     * instance 2. It answers every PDU on the third connection. It writes
     * "A", "B", the number of each instance registered on the third
     * connection, and "E" when the third connection ends to the pipe.
     */
    u_char          hdr[20], payload[1024], resp[28];
    int             conn, fd, ok, nbo, x;
    u_int           len;

    alarm(30);
    close(pipefd[0]);
    for (conn = 0; conn < 3; conn++) {
        fd = listener->f_accept(listener);
        if (fd < 0) {
            n = write(pipefd[1], "X", 1);
            _exit(1);
        }
        for (;;) {
            READ_ALL(fd, hdr, sizeof(hdr), ok);
            if (!ok)
                break;
            nbo = hdr[2] & AGENTX_FLAGS_NETWORK_BYTE_ORDER;
            len = GET32(hdr + 16, nbo);
            if (len > sizeof(payload))
                break;
            READ_ALL(fd, payload, len, ok);
            if (!ok)
                break;
            if (conn == 0 && hdr[1] == AGENTX_MSG_OPEN) {
                n = write(pipefd[1], "A", 1);
                break;
            }
            /* Instance x is registered as prefix 4 and 1.99999.123.x.0. */
            x = 0;
            if (hdr[1] == AGENTX_MSG_REGISTER && len >= 24 &&
                payload[5] == 4 && GET32(payload + 8, nbo) == 1 &&
                GET32(payload + 12, nbo) == 99999 &&
                GET32(payload + 16, nbo) == 123)
                x = GET32(payload + 20, nbo);
            if (conn == 1 && x == 2) {
                n = write(pipefd[1], "B", 1);
                break;
            }
            if (conn == 2 && x > 0) {
                char            c = '0' + x;
                n = write(pipefd[1], &c, 1);
            }
            memcpy(resp, hdr, sizeof(hdr));
            resp[1] = AGENTX_MSG_RESPONSE;
            resp[2] = nbo;
            if (hdr[1] == AGENTX_MSG_OPEN)
                PUT32(resp + 4, 1, nbo);
            PUT32(resp + 16, 8, nbo);
            memset(resp + 20, 0, 8);
            n = write(fd, resp, sizeof(resp));
        }
        close(fd);
    }
    n = write(pipefd[1], "E", 1);
    _exit(0);
}
close(pipefd[1]);
pipefd[1] = -1;
CHECK(pid > 0, "fake master agent started");
if (failed)
    goto out;
/* Stop a hung test; the agent library does not use SIGALRM. */
alarm(30);

/*
 * Reopen after 1 s and lose the master agent while waiting for the Open
 * reply, reopen after 1 s more and lose it while registering instance 2,
 * and reopen after 1 s more. Once the master agent has every instance,
 * wait more than one ping interval so that a second reopen alarm fires.
 */
memset(seen, 0, sizeof(seen));
netsnmp_get_monotonic_clock(&t_start);
for (;;) {
    agent_check_and_process(1);
    if (main_session == NULL) {
        for (i = 0; i < NINSTANCES; i++) {
            instance_oid[8] = i + 1;
            s = netsnmp_subtree_find(instance_oid, OID_LENGTH(instance_oid),
                                     NULL, "");
            if (s && (s->flags & SUBTREE_ATTACHED))
                attached_while_away = 1;
        }
    }
    FD_ZERO(&rfds);
    FD_SET(pipefd[0], &rfds);
    memset(&t_zero, 0, sizeof(t_zero));
    if (!done && select(pipefd[0] + 1, &rfds, NULL, NULL, &t_zero) > 0 &&
        (n = read(pipefd[0], seen + nseen, sizeof(seen) - 1 - nseen)) > 0) {
        nseen += n;
        if (strcmp(seen, "AB123") == 0) {
            done = 1;
            netsnmp_get_monotonic_clock(&t_done);
        }
    }
    netsnmp_get_monotonic_clock(&t_now);
    if ((done && MS_SINCE(t_now, t_done) >= 1500) ||
        MS_SINCE(t_now, t_start) >= 10000)
        break;
}
CHECK(main_session != NULL, "subagent connected to the master agent");
/*
 * Only checked when the loop sees the subagent disconnected. Without the
 * fix, two reopen alarms can fire in one pass and hide that state; the
 * master agent check below catches the missing registrations then.
 */
CHECK(!attached_while_away,
      "no node is marked attached while the master agent is away");
/* The fake master agent may still wait in accept(). */
if (!done)
    kill(pid, SIGTERM);

out:
snmp_shutdown("snmpd");
shutdown_agent();

if (pid > 0) {
    /* The fake master agent writes "E" and exits when the subagent closes. */
    while (nseen < sizeof(seen) - 1 &&
           (n = read(pipefd[0], seen + nseen,
                     sizeof(seen) - 1 - nseen)) > 0)
        nseen += n;
    waitpid(pid, &status, 0);
    CHECK(strcmp(seen, "AB123E") == 0,
          "master agent got every instance after the disconnects");
    if (strcmp(seen, "AB123E") != 0)
        printf("# master agent saw \"%s\"\n", seen);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "fake master agent exited normally");

    /*
     * Messages of handle_agentx_packet() and
     * subagent_open_master_session().
     */
    f = fopen(log_path, "r");
    while (f && fgets(line, sizeof(line), f)) {
        if (strstr(line, "AgentX master disconnected us"))
            disconnects++;
        if (strstr(line, "attempted to be re-opened"))
            reopen_warnings++;
    }
    if (f)
        fclose(f);
    CHECK(disconnects == 2, "subagent logged both disconnects");
    CHECK(reopen_warnings == 0, "no second reopen alarm");
}

if (pipefd[0] >= 0)
    close(pipefd[0]);
if (pipefd[1] >= 0)
    close(pipefd[1]);
if (failed)
    printf("# subagent log: %s\n", log_path);
else
    unlink(log_path);
if (listener) {
    listener->f_close(listener);
    netsnmp_transport_free(listener);
}

SOCK_CLEANUP;
#endif
