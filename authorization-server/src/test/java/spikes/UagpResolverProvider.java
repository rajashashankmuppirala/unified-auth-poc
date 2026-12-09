package spikes;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.spi.InetAddressResolver;
import java.net.spi.InetAddressResolverProvider;
import java.util.stream.Stream;

/**
 * Test-only name resolution: the development hostnames resolve to loopback so tests connect with real hostname
 * verification, with no verification override and no /etc/hosts edit.
 */
public class UagpResolverProvider extends InetAddressResolverProvider {
    @Override
    public InetAddressResolver get(Configuration configuration) {
        InetAddressResolver builtin = configuration.builtinResolver();
        return new InetAddressResolver() {
            @Override
            public Stream<InetAddress> lookupByName(String host, LookupPolicy policy) throws UnknownHostException {
                if (host.endsWith(".uagp.test") || host.endsWith(".uagp.internal")) {
                    return Stream.of(InetAddress.getByAddress(host, new byte[] {127, 0, 0, 1}));
                }
                return builtin.lookupByName(host, policy);
            }
            @Override
            public String lookupByAddress(byte[] addr) throws UnknownHostException { return builtin.lookupByAddress(addr); }
        };
    }
    @Override
    public String name() { return "uagp-test-resolver"; }
}
