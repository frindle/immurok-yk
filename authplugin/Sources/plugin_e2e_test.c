// plugin_e2e_test.c — drives the REAL plugin decision path in-process, with a
// fake authorization engine, so the whole mechanismInvoke flow (config load →
// nonce → relay round-trip → immurok_verify → SetResult) is exercised WITHOUT
// root, without loginwindow, and without a YubiKey. A mock relay (scripts/
// mock-relay.py) plays the role of the client's key using a software P-256 key.
//
// This is the authplugin analogue of immurok-yk's software-signer tests: it
// proves everything except the one hop that genuinely needs the target Mac —
// SecurityAgentHelper actually LOADING the signed bundle at the login window.
//
// Driven by scripts/run-plugin-e2e.sh, which sets IMMUROK_CONFIG and expects a
// decision code as argv[1] (0 = allow, 1 = deny).

#include <Security/AuthorizationPlugin.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// The plugin's exported entry point (from immurok_authplugin.c).
extern OSStatus AuthorizationPluginCreate(const AuthorizationCallbacks *callbacks,
                                          AuthorizationPluginRef *outPlugin,
                                          const AuthorizationPluginInterface **outPluginInterface);

static AuthorizationResult g_decision = (AuthorizationResult)0xFFFFFFFF;
static int g_setresult_called = 0;

static OSStatus fake_SetResult(AuthorizationEngineRef engine, AuthorizationResult result) {
    (void)engine;
    g_decision = result;
    g_setresult_called = 1;
    return errAuthorizationSuccess;
}
static OSStatus fake_DidDeactivate(AuthorizationEngineRef engine) {
    (void)engine; return errAuthorizationSuccess;
}

int main(int argc, char **argv) {
    // argv[1] = expected decision: "allow" or "deny"
    // argv[2] = mechanism id to simulate (e.g. "screensaver" or "console")
    const char *expect = argc > 1 ? argv[1] : "allow";
    const char *mechId = argc > 2 ? argv[2] : "immurok-screensaver";

    AuthorizationCallbacks cb;
    memset(&cb, 0, sizeof(cb));
    cb.version       = kAuthorizationCallbacksVersion;
    cb.SetResult     = fake_SetResult;
    cb.DidDeactivate = fake_DidDeactivate;

    AuthorizationPluginRef plugin = NULL;
    const AuthorizationPluginInterface *iface = NULL;
    if (AuthorizationPluginCreate(&cb, &plugin, &iface) != errAuthorizationSuccess || !iface) {
        fprintf(stderr, "AuthorizationPluginCreate failed\n");
        return 2;
    }

    AuthorizationMechanismRef mech = NULL;
    if (iface->MechanismCreate(plugin, (AuthorizationEngineRef)0x1, mechId, &mech) != errAuthorizationSuccess) {
        fprintf(stderr, "MechanismCreate failed\n");
        return 2;
    }

    OSStatus rc = iface->MechanismInvoke(mech);
    if (rc != errAuthorizationSuccess) {
        fprintf(stderr, "MechanismInvoke returned %d\n", (int)rc);
        return 2;
    }

    if (!g_setresult_called) {
        fprintf(stderr, "SetResult was never called\n");
        return 2;
    }

    const char *got = (g_decision == kAuthorizationResultAllow) ? "allow"
                    : (g_decision == kAuthorizationResultDeny)  ? "deny"
                    : "other";
    int pass = (strcmp(got, expect) == 0);
    printf("  mech=%-22s expected=%-5s got=%-5s  %s\n",
           mechId, expect, got, pass ? "PASS" : "*** FAIL ***");

    iface->MechanismDestroy(mech);
    iface->PluginDestroy(plugin);
    return pass ? 0 : 1;
}
