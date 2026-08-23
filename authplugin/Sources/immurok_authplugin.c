// immurok_authplugin.c — a macOS SecurityAgent authorization plugin that gates
// a login-window / screensaver-unlock authorization on a fresh immurok-yk/v1
// assertion signed by a YubiKey PIV slot held at a REMOTE client.
//
// This is the piece that answers "can a YubiKey at the client authorise access
// to — or unlock of — the Mac itself, not just an action inside a session?".
// It runs in `authorizationhost` (privileged mechanism), which is a
// pre-session, root context that HAS network access (this is how Duo, Okta and
// OpenAI's Codex Computer Use plugin work). See RISK.md for the full analysis,
// the load/signing caveats, and the lockout-recovery procedure.
//
// FLOW (one MechanismInvoke):
//   1. read config (enrolled pubkey, relay endpoint, mode, timeout, action)
//   2. generate a 32-byte CSPRNG nonce
//   3. connect to the localhost relay and send  "IMMUROK1 <action> <nonce_hex>\n"
//      — the relay (a LaunchDaemon, or Clamshell's existing authenticated
//        transport) carries the challenge to the client's YubiKey and returns
//        a DER signature as "<sig_hex>\n"
//   4. verify with immurok_verify() against the enrolled public key
//   5. SetResult(Allow) on success.
//
// SAFETY — THIS IS THE WHOLE POINT OF THE DEFAULT:
//   * mode "observe" (DEFAULT): the mechanism NEVER denies. It performs the
//     full challenge/verify and logs the outcome, but always SetResult(Allow).
//     You can install it into system.login.screensaver and physically cannot be
//     locked out — it only ever observes. Use this until you trust it.
//   * mode "enforce": SetResult(Deny) ONLY on a definitive verification failure
//     (relay answered with a signature and it did not verify). On ANY other
//     condition — missing/unreadable config, no relay, timeout, malformed
//     answer — it STILL fails open (Allow), because those are exactly the
//     transient conditions that would otherwise brick a login. A YubiKey factor
//     that turns a flat battery or a Wi-Fi blip into a lockout is not one you
//     put on your only workstation.
//
// Even in enforce mode this is therefore "deny a KNOWN-BAD signature", not
// "deny unless proven good". That is a deliberate, documented weakening of the
// usual 2FA posture in exchange for lockout-safety on a personal machine; if
// you want strict fail-closed, change kFailOpenOnError below AND make damn sure
// you have the SSH escape hatch (Remote Login uses PAM, not this plugin) and a
// tested Recovery-mode rollback first.

#include "immurok_verify.h"

#include <Security/AuthorizationPlugin.h>
#include <Security/AuthorizationTags.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <os/log.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>

// Change to false ONLY if you want strict fail-closed on errors. Read the
// header comment first; this default is what makes the plugin lockout-safe.
static const bool kFailOpenOnError = true;

static const char *kConfigPath = "/Library/Security/immurok-yk/config";

static os_log_t immurok_log(void) {
    static os_log_t log;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ log = os_log_create("com.frindle.immurok.authplugin", "auth"); });
    return log;
}
#define LOG(fmt, ...) os_log(immurok_log(), "immurok-yk: " fmt, ##__VA_ARGS__)

// ---------------------------------------------------------------------------
// Config (tiny key=value reader; no JSON dependency in the login context)
// ---------------------------------------------------------------------------
typedef struct {
    char  relay_host[64];
    int   relay_port;
    int   timeout_ms;
    bool  enforce;            // false => observe (never deny)
    char  action_console[128];
    char  action_screensaver[128];
    unsigned char pubkey[65]; // X9.63 point
    bool  have_pubkey;
} immurok_config;

static void config_defaults(immurok_config *c) {
    memset(c, 0, sizeof(*c));
    strcpy(c->relay_host, "127.0.0.1");
    c->relay_port = 7695;
    c->timeout_ms = 8000;
    c->enforce = false; // observe by default — see header
    strcpy(c->action_console, "login-console");
    strcpy(c->action_screensaver, "unlock-screensaver");
}

static long hex2bin(const char *hex, unsigned char *out, size_t out_cap) {
    size_t n = strlen(hex);
    while (n > 0 && (hex[n-1] == '\n' || hex[n-1] == '\r' || hex[n-1] == ' ')) n--;
    if (n % 2 != 0 || n / 2 > out_cap) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned int b;
        if (sscanf(hex + 2*i, "%2x", &b) != 1) return -1;
        out[i] = (unsigned char)b;
    }
    return (long)(n / 2);
}

static void trim(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n-1] == '\n' || s[n-1] == '\r' || s[n-1] == ' ' || s[n-1] == '\t')) s[--n] = 0;
}

// Returns true if a config file was found and parsed. On false, *c holds the
// defaults (observe mode), which is the safe posture.
static bool config_load(immurok_config *c) {
    config_defaults(c);
    // IMMUROK_CONFIG overrides the path — for the offline self-test only. In the
    // login context authorizationhost has a controlled root environment, and
    // anyone who can set its env already has root, so this is not new surface.
    const char *path = getenv("IMMUROK_CONFIG");
    if (!path) path = kConfigPath;
    FILE *f = fopen(path, "r");
    if (!f) { LOG("no config at %s — staying in observe mode", path); return false; }

    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        char *key = line, *val = eq + 1;
        trim(key); trim(val);
        // (leading spaces on val)
        while (*val == ' ') val++;

        if (!strcmp(key, "relay_host"))        { strncpy(c->relay_host, val, sizeof(c->relay_host)-1); }
        else if (!strcmp(key, "relay_port"))   { c->relay_port = atoi(val); }
        else if (!strcmp(key, "timeout_ms"))   { c->timeout_ms = atoi(val); }
        else if (!strcmp(key, "mode"))         { c->enforce = (strcmp(val, "enforce") == 0); }
        else if (!strcmp(key, "action_console")) { strncpy(c->action_console, val, sizeof(c->action_console)-1); }
        else if (!strcmp(key, "action_screensaver")) { strncpy(c->action_screensaver, val, sizeof(c->action_screensaver)-1); }
        else if (!strcmp(key, "pubkey")) {
            long n = hex2bin(val, c->pubkey, sizeof(c->pubkey));
            c->have_pubkey = (n == 65 && c->pubkey[0] == 0x04);
        }
    }
    fclose(f);
    return true;
}

// ---------------------------------------------------------------------------
// Relay I/O — connect to localhost relay, send challenge, read signature.
// Everything here is best-effort with a hard timeout; failure => empty sig.
// ---------------------------------------------------------------------------
static bool set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags != -1 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) != -1;
}

// Connect with timeout. Returns fd >= 0 or -1.
static int relay_connect(const char *host, int port, int timeout_ms) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (!set_nonblocking(fd)) { close(fd); return -1; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) { close(fd); return -1; }

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc == 0) return fd;
    if (errno != EINPROGRESS) { close(fd); return -1; }

    fd_set wset;
    FD_ZERO(&wset);
    FD_SET(fd, &wset);
    struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
    rc = select(fd + 1, NULL, &wset, NULL, &tv);
    if (rc <= 0) { close(fd); return -1; }

    int soerr = 0; socklen_t l = sizeof(soerr);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &l) < 0 || soerr != 0) { close(fd); return -1; }
    return fd;
}

// Runs the challenge/response with the relay. On success writes the DER
// signature into sig (up to sig_cap) and returns its length; returns -1 on any
// failure (no relay, timeout, malformed answer, explicit DENY).
static long relay_challenge(const immurok_config *c, const char *action,
                            const unsigned char *nonce,
                            unsigned char *sig, size_t sig_cap) {
    int fd = relay_connect(c->relay_host, c->relay_port, c->timeout_ms);
    if (fd < 0) { LOG("relay unreachable at %s:%d", c->relay_host, c->relay_port); return -1; }

    char nonce_hex[65];
    for (int i = 0; i < 32; i++) sprintf(nonce_hex + 2*i, "%02x", nonce[i]);
    nonce_hex[64] = 0;

    char req[256];
    int reqlen = snprintf(req, sizeof(req), "IMMUROK1 %s %s\n", action, nonce_hex);

    // Best-effort blocking-ish write within the timeout window.
    ssize_t off = 0;
    while (off < reqlen) {
        fd_set wset; FD_ZERO(&wset); FD_SET(fd, &wset);
        struct timeval tv = { c->timeout_ms / 1000, (c->timeout_ms % 1000) * 1000 };
        if (select(fd + 1, NULL, &wset, NULL, &tv) <= 0) { close(fd); return -1; }
        ssize_t w = write(fd, req + off, (size_t)(reqlen - off));
        if (w <= 0) { if (errno == EAGAIN) continue; close(fd); return -1; }
        off += w;
    }

    // Read a single line answer within the timeout.
    char resp[1024];
    size_t rlen = 0;
    for (;;) {
        fd_set rset; FD_ZERO(&rset); FD_SET(fd, &rset);
        struct timeval tv = { c->timeout_ms / 1000, (c->timeout_ms % 1000) * 1000 };
        if (select(fd + 1, &rset, NULL, NULL, &tv) <= 0) { close(fd); return -1; }
        ssize_t r = read(fd, resp + rlen, sizeof(resp) - 1 - rlen);
        if (r < 0) { if (errno == EAGAIN) continue; close(fd); return -1; }
        if (r == 0) break;
        rlen += (size_t)r;
        if (memchr(resp, '\n', rlen)) break;
        if (rlen >= sizeof(resp) - 1) break;
    }
    close(fd);
    resp[rlen] = 0;

    char *nl = strchr(resp, '\n'); if (nl) *nl = 0;
    if (rlen == 0 || strncmp(resp, "DENY", 4) == 0) return -1;

    long n = hex2bin(resp, sig, sig_cap);
    if (n <= 0) { LOG("relay answer not a hex signature"); return -1; }
    return n;
}

// ---------------------------------------------------------------------------
// Plugin / mechanism plumbing (Apple's AuthorizationPlugin.h protocol)
// ---------------------------------------------------------------------------
typedef struct { const AuthorizationCallbacks *cb; } PluginRef;

typedef struct {
    const PluginRef        *plugin;
    AuthorizationEngineRef  engine;
    char                    mechanismId[128];
} MechanismRef;

static OSStatus pluginDestroy(AuthorizationPluginRef inPlugin) {
    free((void *)inPlugin);
    return errAuthorizationSuccess;
}

static OSStatus mechanismCreate(AuthorizationPluginRef inPlugin,
                                AuthorizationEngineRef inEngine,
                                AuthorizationMechanismId mechanismId,
                                AuthorizationMechanismRef *outMechanism) {
    MechanismRef *m = calloc(1, sizeof(MechanismRef));
    if (!m) return errAuthorizationInternal;
    m->plugin = (const PluginRef *)inPlugin;
    m->engine = inEngine;
    if (mechanismId) strncpy(m->mechanismId, mechanismId, sizeof(m->mechanismId) - 1);
    *outMechanism = (AuthorizationMechanismRef)m;
    return errAuthorizationSuccess;
}

static OSStatus mechanismDeactivate(AuthorizationMechanismRef inMechanism) {
    MechanismRef *m = (MechanismRef *)inMechanism;
    return m->plugin->cb->DidDeactivate(m->engine);
}

static OSStatus mechanismDestroy(AuthorizationMechanismRef inMechanism) {
    free(inMechanism);
    return errAuthorizationSuccess;
}

// The single point where a decision is produced. Always logs; only ever denies
// in enforce mode AND only for a definitively-bad signature.
static OSStatus mechanismInvoke(AuthorizationMechanismRef inMechanism) {
    MechanismRef *m = (MechanismRef *)inMechanism;
    const AuthorizationCallbacks *cb = m->plugin->cb;

    immurok_config cfg;
    config_load(&cfg);

    // Pick the action string from which right invoked us.
    const char *action = cfg.action_console;
    if (strstr(m->mechanismId, "screensaver") || strstr(m->mechanismId, "unlock")) {
        action = cfg.action_screensaver;
    }

    // Default decision is ALWAYS allow; we only flip to deny under the strict
    // conditions below. This ordering is the safety invariant.
    UInt32 decision = kAuthorizationResultAllow;

    if (!cfg.have_pubkey) {
        LOG("no enrolled pubkey — observe/allow (mechanism=%{public}s)", m->mechanismId);
        goto set;
    }

    unsigned char nonce[32];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(nonce), nonce) != errSecSuccess) {
        LOG("nonce generation failed — fail-open allow");
        goto set;
    }

    unsigned char sig[256];
    long siglen = relay_challenge(&cfg, action, nonce, sig, sizeof(sig));
    if (siglen < 0) {
        // No relay / timeout / no answer. Transient — never lock out over this.
        LOG("no assertion for action=%{public}s (relay/timeout) — %{public}s",
            action, (cfg.enforce && !kFailOpenOnError) ? "DENY" : "allow");
        if (cfg.enforce && !kFailOpenOnError) decision = kAuthorizationResultDeny;
        goto set;
    }

    immurok_result vr = immurok_verify(action, nonce, sizeof(nonce),
                                       sig, (size_t)siglen,
                                       cfg.pubkey, sizeof(cfg.pubkey));
    if (vr == IMMUROK_OK) {
        LOG("VALID assertion for action=%{public}s — allow", action);
        decision = kAuthorizationResultAllow;
    } else {
        // The relay returned a signature and it did NOT verify. This is the one
        // condition we treat as a real, actionable failure.
        LOG("INVALID assertion (code=%d) for action=%{public}s — %{public}s",
            vr, action, cfg.enforce ? "DENY" : "observe/allow");
        if (cfg.enforce) decision = kAuthorizationResultDeny;
    }

set:
    return cb->SetResult(m->engine, decision);
}

static AuthorizationPluginInterface pluginInterface = {
    kAuthorizationPluginInterfaceVersion,
    pluginDestroy,
    mechanismCreate,
    mechanismInvoke,
    mechanismDeactivate,
    mechanismDestroy
};

// The exported entry point loginwindow/authorizationhost looks up by name.
OSStatus AuthorizationPluginCreate(const AuthorizationCallbacks *callbacks,
                                   AuthorizationPluginRef *outPlugin,
                                   const AuthorizationPluginInterface **outPluginInterface) {
    PluginRef *p = calloc(1, sizeof(PluginRef));
    if (!p) return errAuthorizationInternal;
    p->cb = callbacks;
    *outPlugin = (AuthorizationPluginRef)p;
    *outPluginInterface = &pluginInterface;
    return errAuthorizationSuccess;
}
