package com.shashank.unifiedauth.tests.delegation;

import com.shashank.unifiedauth.tests.support.OAuthTestClient.Response;

/** Lets other test packages use the package-private delegation helpers without widening them. */
public final class DelegationSupportBridge {
    private DelegationSupportBridge() { }

    public static Response machine(String scope) throws Exception { return DelegationSupport.machine(scope); }
}
