package com.shashank.unifiedauth.authserver.config;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/** Tells providers which listener the current request arrived on. Decided by the local port, never by a header or parameter. */
@Component
public class ListenerGuard {

    private final ListenerProperties props;

    public ListenerGuard(ListenerProperties props) {
        this.props = props;
    }

    public boolean isPrivate(HttpServletRequest request) {
        return request.getLocalPort() == props.privatePort();
    }

    /** true only when called inside a request that arrived on the private port; false (fail closed) when there is no request */
    public boolean onPrivateListener() {
        return RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes a && isPrivate(a.getRequest());
    }
}
