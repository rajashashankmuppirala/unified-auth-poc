package com.shashank.unifiedauth.gateway.cache;

import com.github.benmanes.caffeine.cache.Ticker;
import com.shashank.unifiedauth.gateway.audit.GatewayEvents;
import com.shashank.unifiedauth.gateway.exchange.ExchangeProperties;
import com.shashank.unifiedauth.gateway.exchange.TokenExchanger;
import com.shashank.unifiedauth.gateway.metrics.ExchangeMetrics;
import com.shashank.unifiedauth.gateway.metrics.MeteredTokenExchanger;
import java.time.Clock;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

/**
 * Decorates the ONE real {@link TokenExchanger}: innermost a timer (every actual exchange is measured), then, only when {@code uagp.token-cache.enabled=true}, the cache. With the cache
 * off the request path is the verified one plus a timer. The decoration is applied to whichever exchanger bean exists (the real client, or a test stub).
 */
@Configuration
@EnableConfigurationProperties(CacheProperties.class)
public class ExchangeDecorationConfig {

    @Bean
    static BeanPostProcessor exchangeDecorator(ObjectProvider<CacheProperties> cacheProps, ObjectProvider<ExchangeMetrics> metrics, ObjectProvider<SourceRevalidator> revalidator,
                                               ObjectProvider<GatewayEvents> events, ObjectProvider<ExchangeProperties> exchange) {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessAfterInitialization(Object bean, String name) {
                if (!(bean instanceof TokenExchanger t) || bean instanceof MeteredTokenExchanger || bean instanceof CachingTokenExchanger) return bean;
                TokenExchanger metered = new MeteredTokenExchanger(t, metrics.getObject());
                CacheProperties p = cacheProps.getObject();
                if (!p.enabled()) return metered;
                var props = exchange.getIfAvailable();
                String actor = props == null ? "api-gateway" : props.clientId();
                TokenCache cache = new TokenCache(p.maxEntries(), p.expiryMargin(), Clock.systemUTC(), Ticker.systemTicker());
                return new CachingTokenExchanger(metered, revalidator.getObject(), cache, new CredentialFingerprint(), actor, events.getObject(), metrics.getObject());
            }
        };
    }

    @Bean
    @Profile("!test")
    @org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(prefix = "uagp.token-cache", name = "enabled", havingValue = "true")
    SourceRevalidator introspectionRevalidator(ExchangeProperties props, ExchangeMetrics metrics) { return new IntrospectionRevalidator(props, metrics); }

}
