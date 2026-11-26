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
package io.gravitee.policy.jwt.utils;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * @author GraviteeSource Team
 */
class UrlRedactorTest {

    @ParameterizedTest
    @MethodSource("provideUrlsToRedact")
    void shouldRedactUrl(String url, String expected) {
        assertThat(UrlRedactor.redact(url)).isEqualTo(expected);
    }

    private static Stream<Arguments> provideUrlsToRedact() {
        return Stream.of(
            Arguments.of(
                "https://user:secret@gravitee.io:8443/.well-known/jwks.json?token=abc#part",
                "https://gravitee.io:8443/.well-known/jwks.json"
            ),
            Arguments.of("https://user:p@ss@gravitee.io/.well-known/jwks.json", "https://gravitee.io/.well-known/jwks.json"),
            Arguments.of("https://gravitee.io/.well-known/jwks.json", "https://gravitee.io/.well-known/jwks.json"),
            Arguments.of("http://jwks_host.internal/keys", "http://jwks_host.internal/keys"),
            Arguments.of("https://gravitee.io", "https://gravitee.io"),
            Arguments.of("not a url", UrlRedactor.UNPARSABLE_URL),
            Arguments.of("mailto:someone@gravitee.io", UrlRedactor.UNPARSABLE_URL),
            Arguments.of("/.well-known/jwks.json", UrlRedactor.UNPARSABLE_URL),
            Arguments.of("//gravitee.io/.well-known/jwks.json", UrlRedactor.UNPARSABLE_URL),
            Arguments.of(null, UrlRedactor.UNPARSABLE_URL)
        );
    }

    @ParameterizedTest
    @MethodSource("provideTextsToRedact")
    void shouldRedactUrlsInText(String text, String expected) {
        assertThat(UrlRedactor.redactText(text)).isEqualTo(expected);
    }

    private static Stream<Arguments> provideTextsToRedact() {
        return Stream.of(
            Arguments.of(
                "The timeout period of 500ms has been exceeded while executing GET /jwks.json?token=abc for server gravitee.io:443",
                "The timeout period of 500ms has been exceeded while executing GET /jwks.json for server gravitee.io:443"
            ),
            Arguments.of(
                "Cannot reach https://user:secret@gravitee.io/jwks.json?token=abc#part now",
                "Cannot reach https://gravitee.io/jwks.json now"
            ),
            Arguments.of("Connection refused: gravitee.io/10.0.0.1:443", "Connection refused: gravitee.io/10.0.0.1:443"),
            Arguments.of("", ""),
            Arguments.of(null, null)
        );
    }
}
