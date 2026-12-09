package com.shashank.unifiedauth.authserver.identity;

import java.util.List;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * Local sign-in (T035): looked up by login name, but the principal name is the stable user id, which becomes the token
 * subject. A disabled user is returned disabled so authentication fails; the failure handler hides the reason.
 */
@Service
public class LocalUserDetailsService implements UserDetailsService {

    private final UserRepository users;

    public LocalUserDetailsService(UserRepository users) {
        this.users = users;
    }

    @Override
    public UserDetails loadUserByUsername(String loginName) throws UsernameNotFoundException {
        UserAccount u = users.findByLoginName(loginName).orElseThrow(() -> new UsernameNotFoundException("unknown login"));
        if (u.passwordHash() == null) throw new UsernameNotFoundException("no local credential");
        return User.withUsername(u.id()).password(u.passwordHash()).disabled(!u.enabled())
                .authorities(users.rolesOf(u.id()).stream().map(r -> new SimpleGrantedAuthority("ROLE_" + r)).toList()).build();
    }

    /** the same principal shape for a federated user, so both sign-ins produce one authentication type */
    public UserDetails forUser(UserAccount u) {
        List<SimpleGrantedAuthority> roles = users.rolesOf(u.id()).stream().map(r -> new SimpleGrantedAuthority("ROLE_" + r)).toList();
        return User.withUsername(u.id()).password("{noop}").authorities(roles).build();
    }
}
