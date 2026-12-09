package com.shashank.unifiedauth.authserver.tokens;

import com.shashank.unifiedauth.authserver.identity.UserRepository;
import java.util.function.Function;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationContext;
import org.springframework.stereotype.Component;

/** Minimal UserInfo (T038): the stable subject and a display name. No email, no roles, no upstream data. */
@Component
public class UserInfoMapper implements Function<OidcUserInfoAuthenticationContext, OidcUserInfo> {

    private final UserRepository users;

    public UserInfoMapper(UserRepository users) {
        this.users = users;
    }

    @Override
    public OidcUserInfo apply(OidcUserInfoAuthenticationContext context) {
        String sub = context.getAuthorization().getPrincipalName();
        OidcUserInfo.Builder b = OidcUserInfo.builder().subject(sub);
        users.findById(sub).ifPresent(u -> b.name(u.displayName()));
        return b.build();
    }
}
