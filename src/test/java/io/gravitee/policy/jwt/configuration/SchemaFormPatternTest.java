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

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.util.regex.Pattern;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Audiences and authorization servers are compared with the token claims once their surrounding whitespace is stripped,
 * so the form accepts it, but refuses a blank entry or whitespace inside a value, which would match no token.
 * JSON Schema applies a pattern as an unanchored search, as {@code find()} does.
 */
class SchemaFormPatternTest {

    @ParameterizedTest
    @CsvSource(
        delimiter = '|',
        value = {
            "/properties/audiences/items/pattern|api://mcp-server|true",
            "/properties/audiences/items/pattern|'api://mcp-server '|true",
            "/properties/audiences/items/pattern|' api://mcp-server'|true",
            "/properties/audiences/items/pattern|'api://mcp server'|false",
            "/properties/audiences/items/pattern|' '|false",
            "/properties/audiences/items/pattern|''|false",
            "/properties/protectedResourceMetadata/properties/authorizationServers/items/pattern|https://issuer.example/|true",
            "/properties/protectedResourceMetadata/properties/authorizationServers/items/pattern|' https://issuer.example/ '|true",
            "/properties/protectedResourceMetadata/properties/authorizationServers/items/pattern|'https://issuer.example/ tenant'|false",
            "/properties/protectedResourceMetadata/properties/authorizationServers/items/pattern|' '|false",
        }
    )
    void should_accept_one_value_surrounded_by_optional_whitespace(String patternPointer, String value, boolean accepted) throws Exception {
        String pattern = schema().at(patternPointer).asText(null);

        assertThat(pattern).isNotNull();
        assertThat(Pattern.compile(pattern).matcher(value).find()).isEqualTo(accepted);
    }

    /**
     * The expressions the documentation shows must be accepted as they are: an expression holds no whitespace.
     */
    @ParameterizedTest
    @CsvSource(
        delimiter = '|',
        quoteCharacter = '"',
        value = {
            "/properties/protectedResourceMetadata/properties/authorizationServers/items/pattern|https://idp.example.com/realms/{#request.host.split('[.:]')[0]}",
            "/properties/protectedResourceMetadata/properties/authorizationServers/items/pattern|{#request.host.matches('[a-z0-9-]+[.]mcp[.]example[.]com(:[0-9]+)?')?'https://idp.example.com/realms/'+#request.host.split('[.:]')[0]:null}",
            "/properties/audiences/items/pattern|https://{#request.host.split(':')[0]}/mcp",
            "/properties/protectedResourceMetadata/properties/authorizationServers/items/pattern|https://idp.example.com/realms/{#request.host.toLowerCase().split('[.:]')[0]}",
        }
    )
    void should_accept_the_documented_expressions(String patternPointer, String value) throws Exception {
        assertThat(Pattern.compile(schema().at(patternPointer).asText()).matcher(value).find()).isTrue();
        assertThat(value).doesNotContainAnyWhitespaces();
    }

    private static JsonNode schema() throws Exception {
        try (InputStream schema = SchemaFormPatternTest.class.getResourceAsStream("/schemas/schema-form.json")) {
            return new ObjectMapper().readTree(schema);
        }
    }
}
