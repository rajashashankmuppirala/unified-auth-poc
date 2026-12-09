package com.shashank.unifiedauth.authserver.identity;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;

/**
 * Completes a federated sign-in (T041). The upstream authentication is replaced by the SAME principal type a local sign-in
 * produces (a UsernamePasswordAuthenticationToken whose name is the local user id), so authorizations and tokens look
 * identical. Only the upstream ID token is kept in the session, solely to hint a later upstream logout.
 */
public class FederatedLoginSuccessHandler implements AuthenticationSuccessHandler {

    public static final String UPSTREAM_ID_TOKEN = "uagp.upstream.id_token";

    private final FederatedIdentityService federation;
    private final LocalUserDetailsService localUsers;
    private final AuthenticationFailureHandler failureHandler;
    private final SessionRegistry sessions;
    private final SecurityContextRepository contexts = new HttpSessionSecurityContextRepository();
    private final AuthenticationSuccessHandler delegate = new SavedRequestAwareAuthenticationSuccessHandler();

    public FederatedLoginSuccessHandler(FederatedIdentityService federation, LocalUserDetailsService localUsers, AuthenticationFailureHandler failureHandler, SessionRegistry sessions) {
        this.sessions = sessions;
        this.federation = federation;
        this.localUsers = localUsers;
        this.failureHandler = failureHandler;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response, Authentication authentication) throws IOException, jakarta.servlet.ServletException {
        try {
            OidcUser upstream = (OidcUser) ((OAuth2AuthenticationToken) authentication).getPrincipal();
            UserAccount local = federation.resolve(upstream.getIssuer() == null ? null : upstream.getIssuer().toString(), upstream.getSubject(),
                    upstream.getFullName(), upstream.getEmail());
            UserDetails details = localUsers.forUser(local);
            // The factor authority records HOW and WHEN the user authenticated; the framework derives the ID token's auth_time from it.
            List<GrantedAuthority> authorities = new ArrayList<>(details.getAuthorities());
            authorities.add(FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.AUTHORIZATION_CODE_AUTHORITY));
            Authentication sameAsLocal = UsernamePasswordAuthenticationToken.authenticated(details, null, authorities);
            SecurityContext context = SecurityContextHolder.createEmptyContext();
            context.setAuthentication(sameAsLocal);
            SecurityContextHolder.setContext(context);
            contexts.saveContext(context, request, response);
            // The sign-in time for the ID token's auth_time is found through the session registry by principal: register the LOCAL principal.
            String sessionId = request.getSession().getId();
            sessions.removeSessionInformation(sessionId);
            sessions.registerNewSession(sessionId, sameAsLocal.getPrincipal());
            request.getSession().setAttribute(UPSTREAM_ID_TOKEN, upstream.getIdToken().getTokenValue());
            delegate.onAuthenticationSuccess(request, response, sameAsLocal);
        } catch (AuthenticationException e) {
            SecurityContextHolder.clearContext();
            failureHandler.onAuthenticationFailure(request, response, e);
        }
    }
}
