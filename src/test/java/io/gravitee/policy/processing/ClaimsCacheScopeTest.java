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
package io.gravitee.policy.processing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.JWTProcessor;
import org.junit.jupiter.api.Test;

class ClaimsCacheScopeTest {

    private static final String SECRET = "a-shared-secret-of-at-least-32-bytes";

    @Test
    void should_be_equal_for_the_same_key_source() {
        assertThat(ClaimsCacheScope.ofKeySource(SECRET)).isEqualTo(ClaimsCacheScope.ofKeySource(SECRET));
        assertThat(ClaimsCacheScope.ofKeySource(SECRET)).hasSameHashCodeAs(ClaimsCacheScope.ofKeySource(SECRET));
    }

    @Test
    void should_differ_for_another_key_source() {
        assertThat(ClaimsCacheScope.ofKeySource(SECRET)).isNotEqualTo(ClaimsCacheScope.ofKeySource(SECRET + "-other"));
    }

    @Test
    void should_be_equal_for_the_same_processor_and_differ_for_another() {
        JWTProcessor<SecurityContext> processor = mock(JWTProcessor.class);

        assertThat(ClaimsCacheScope.ofProcessor(processor)).isEqualTo(ClaimsCacheScope.ofProcessor(processor));
        assertThat(ClaimsCacheScope.ofProcessor(processor)).isNotEqualTo(ClaimsCacheScope.ofProcessor(mock(JWTProcessor.class)));
    }

    @Test
    void should_not_equal_a_scope_of_another_kind_or_none() {
        assertThat(ClaimsCacheScope.ofKeySource(SECRET)).isNotEqualTo(ClaimsCacheScope.NONE);
        assertThat(ClaimsCacheScope.ofKeySource(SECRET)).isNotEqualTo(ClaimsCacheScope.ofProcessor(mock(JWTProcessor.class)));
        assertThat(ClaimsCacheScope.ofProcessor(mock(JWTProcessor.class))).isNotEqualTo(ClaimsCacheScope.NONE);
    }

    @Test
    void should_not_show_the_key_source() {
        assertThat(ClaimsCacheScope.ofKeySource(SECRET).toString()).doesNotContain(SECRET);
    }

    @Test
    void should_refuse_a_missing_processor() {
        assertThatThrownBy(() -> ClaimsCacheScope.ofProcessor(null)).isInstanceOf(NullPointerException.class);
    }
}
