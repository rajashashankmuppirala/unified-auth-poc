package com.shashank.unifiedauth.tests.support;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.http.HttpClient;

/** Creates a plain HTTP client with its own cookies and explicit redirect handling. */
public final class HttpClients {
    private HttpClients() { }

    public static HttpClient client() {
        return HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER)
                .cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL)).build();
    }
}
