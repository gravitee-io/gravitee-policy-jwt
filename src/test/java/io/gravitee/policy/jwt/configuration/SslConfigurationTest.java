/*
 * Copyright © 2015 The Gravitee team (http://gravitee.io)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.gravitee.policy.jwt.configuration;

import static org.assertj.core.api.Assertions.assertThat;

import io.gravitee.policy.jwt.configuration.SslConfiguration.TrustStore;
import io.gravitee.policy.jwt.configuration.SslConfiguration.TrustStoreType;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class SslConfigurationTest {

    private static final String DEFAULT = SslConfiguration.cacheKey(new SslConfiguration());

    @Test
    void should_give_the_same_cache_key_to_missing_and_default_settings() {
        SslConfiguration withoutTrustStore = new SslConfiguration();
        withoutTrustStore.setTrustStore(null);
        SslConfiguration withoutType = new SslConfiguration(false, new TrustStore(null, null, null, null));

        assertThat(SslConfiguration.cacheKey(null)).isEqualTo(DEFAULT);
        assertThat(SslConfiguration.cacheKey(withoutTrustStore)).isEqualTo(DEFAULT);
        assertThat(SslConfiguration.cacheKey(withoutType)).isEqualTo(DEFAULT);
    }

    @Test
    void should_give_the_same_cache_key_to_equal_settings() {
        assertThat(SslConfiguration.cacheKey(pem("/a.pem", "secret"))).isEqualTo(SslConfiguration.cacheKey(pem("/a.pem", "secret")));
    }

    static Stream<Arguments> settingsThatDifferFromEachOther() {
        SslConfiguration trustAll = new SslConfiguration();
        trustAll.setTrustAll(true);
        return Stream.of(
            Arguments.of(new SslConfiguration(), trustAll),
            Arguments.of(pem("/a.pem", null), new SslConfiguration(false, new TrustStore(TrustStoreType.JKS, "/a.pem", null, null))),
            Arguments.of(pem("/a.pem", null), pem("/b.pem", null)),
            Arguments.of(pem("/a.pem", "one"), pem("/a.pem", "two")),
            Arguments.of(
                new SslConfiguration(false, new TrustStore(TrustStoreType.PEM, null, "content-a", null)),
                new SslConfiguration(false, new TrustStore(TrustStoreType.PEM, null, "content-b", null))
            ),
            // Same characters, split differently between two fields.
            Arguments.of(
                new SslConfiguration(false, new TrustStore(TrustStoreType.PEM, "ab", "c", null)),
                new SslConfiguration(false, new TrustStore(TrustStoreType.PEM, "a", "bc", null))
            ),
            Arguments.of(
                new SslConfiguration(false, new TrustStore(TrustStoreType.PEM, null, "", null)),
                new SslConfiguration(false, new TrustStore(TrustStoreType.PEM, "", null, null))
            )
        );
    }

    @ParameterizedTest
    @MethodSource("settingsThatDifferFromEachOther")
    void should_give_different_cache_keys_to_different_settings(SslConfiguration one, SslConfiguration other) {
        assertThat(SslConfiguration.cacheKey(one)).isNotEqualTo(SslConfiguration.cacheKey(other));
    }

    @Test
    void should_not_reveal_the_trust_store_content_or_password() {
        String key = SslConfiguration.cacheKey(
            new SslConfiguration(false, new TrustStore(TrustStoreType.JKS, null, "inline-store-content", "store-password"))
        );

        assertThat(key).doesNotContain("inline-store-content").doesNotContain("store-password").hasSize(64);
    }

    private static SslConfiguration pem(String path, String password) {
        return new SslConfiguration(false, new TrustStore(TrustStoreType.PEM, path, null, password));
    }
}
