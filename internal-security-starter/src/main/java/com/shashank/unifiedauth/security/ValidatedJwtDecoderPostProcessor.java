package com.shashank.unifiedauth.security;

import org.springframework.beans.BeansException;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.BeanFactoryAware;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;

/**
 * Makes the starter's validators unconditional for role {@code service} (SEC-011, ADR-0016, review finding IR-02). The starter's own decoder backs off to any other
 * {@code JwtDecoder} bean, which used to take the issuer, audience, type, classification and allowed-caller validators with it. Every {@code JwtDecoder} bean of a service is now
 * wrapped: whatever it verifies, its result must also pass {@link InternalTokenValidators#forService}. A service cannot opt out, and the wrapper fails closed.
 */
final class ValidatedJwtDecoderPostProcessor implements BeanPostProcessor, BeanFactoryAware {

    static final String STARTER_DECODER = "platformJwtDecoder";

    private BeanFactory beans;
    private volatile OAuth2TokenValidator<Jwt> validator;

    @Override
    public void setBeanFactory(BeanFactory beanFactory) throws BeansException { this.beans = beanFactory; }

    @Override
    public Object postProcessAfterInitialization(Object bean, String name) throws BeansException {
        if (!(bean instanceof JwtDecoder decoder) || bean instanceof Validated || STARTER_DECODER.equals(name)) return bean;
        return new Validated(decoder, validator());
    }

    private OAuth2TokenValidator<Jwt> validator() {
        OAuth2TokenValidator<Jwt> v = validator;
        if (v == null) {
            v = InternalTokenValidators.forService(beans.getBean(PlatformSecurityProperties.class));
            validator = v;
        }
        return v;
    }

    /** decodes with the wrapped decoder, then applies the starter's validators to the result */
    static final class Validated implements JwtDecoder {
        private final JwtDecoder delegate;
        private final OAuth2TokenValidator<Jwt> validator;

        Validated(JwtDecoder delegate, OAuth2TokenValidator<Jwt> validator) {
            this.delegate = delegate;
            this.validator = validator;
        }

        @Override
        public Jwt decode(String token) throws JwtException {
            Jwt jwt = delegate.decode(token);
            OAuth2TokenValidatorResult result = validator.validate(jwt);
            if (result.hasErrors()) throw new JwtValidationException("The token failed the service's validation", result.getErrors());
            return jwt;
        }
    }
}
