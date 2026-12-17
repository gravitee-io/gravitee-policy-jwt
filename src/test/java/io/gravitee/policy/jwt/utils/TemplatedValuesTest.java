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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import io.gravitee.el.TemplateEngine;
import io.gravitee.el.exceptions.ExpressionEvaluationException;
import io.gravitee.el.spel.context.SecuredResolver;
import io.gravitee.gateway.reactive.api.context.http.HttpPlainExecutionContext;
import io.gravitee.gateway.reactive.api.context.http.HttpPlainRequest;
import io.gravitee.gateway.reactive.api.el.EvaluableRequest;
import io.reactivex.rxjava3.core.Maybe;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.expression.ParseException;

class TemplatedValuesTest {

    private static final Predicate<String> ANY = value -> true;

    /**
     * The gateway loads the EL method whitelist at startup; without it, no method can be called from an expression.
     */
    @BeforeAll
    static void initializeExpressionLanguage() {
        SecuredResolver.initialize(null);
    }

    @Nested
    class Configured {

        @Test
        void should_be_empty_when_nothing_is_configured() {
            assertThat(TemplatedValues.of(null, ANY).isEmpty()).isTrue();
            assertThat(TemplatedValues.of(List.of(), ANY).isEmpty()).isTrue();
            assertThat(TemplatedValues.of(Arrays.asList(" ", null, "\n"), ANY).isEmpty()).isTrue();
        }

        @Test
        void should_count_a_template_as_configured_without_evaluating_it() {
            TemplatedValues values = TemplatedValues.of(List.of("https://idp.example/{#request.host}"), ANY);

            assertThat(values.isEmpty()).isFalse();
            assertThat(values.isTemplated()).isTrue();
        }

        @Test
        void should_not_be_templated_without_an_expression() {
            assertThat(
                TemplatedValues.of(List.of("https://idp.example/realms/a", "api://#fragment", "{not-el}"), ANY).isTemplated()
            ).isFalse();
        }
    }

    @Nested
    class StaticValues {

        @Test
        void should_return_the_stripped_non_blank_entries_in_order_without_touching_the_template_engine() {
            TemplateEngine engine = mock(TemplateEngine.class);
            TemplatedValues values = TemplatedValues.of(Arrays.asList(" b ", null, "", "a\n", "b", "not-a-url"), value -> false);

            assertThat(values.resolve(() -> engine).blockingGet()).containsExactly("b", "a", "b", "not-a-url");
            verifyNoInteractions(engine);
        }

        @Test
        void should_not_touch_the_execution_context() {
            HttpPlainExecutionContext ctx = mock(HttpPlainExecutionContext.class);

            assertThat(TemplatedValues.of(List.of("https://idp.example/"), ANY).resolve(ctx).blockingGet()).containsExactly(
                "https://idp.example/"
            );
            verifyNoInteractions(ctx);
        }
    }

    @Nested
    class Templates {

        @Test
        void should_evaluate_with_the_cached_async_evaluation() {
            TemplateEngine engine = mock(TemplateEngine.class);
            when(engine.eval("{#tenant}", String.class)).thenReturn(Maybe.just("acme"));

            assertThat(
                TemplatedValues.of(List.of("{#tenant}"), ANY)
                    .resolve(() -> engine)
                    .blockingGet()
            ).containsExactly("acme");
            verify(engine, never()).getValue(anyString(), any());
            verify(engine, never()).evalNow(anyString(), any());
        }

        @Test
        void should_keep_static_entries_and_order_and_drop_duplicates() {
            TemplateEngine engine = mock(TemplateEngine.class);
            when(engine.eval("https://idp.example/{#tenant}", String.class)).thenReturn(Maybe.just("https://idp.example/acme"));
            when(engine.eval("{#other}", String.class)).thenReturn(Maybe.just("https://static.example/"));

            List<String> resolved = TemplatedValues.of(
                List.of("https://static.example/", "https://idp.example/{#tenant}", "{#other}", "https://idp.example/{#tenant}"),
                ANY
            )
                .resolve(() -> engine)
                .blockingGet();

            assertThat(resolved).containsExactly("https://static.example/", "https://idp.example/acme");
        }

        @Test
        void should_strip_resolved_values_and_drop_blank_and_null_ones() {
            TemplateEngine engine = mock(TemplateEngine.class);
            when(engine.eval("{#padded}", String.class)).thenReturn(Maybe.just(" acme\n"));
            when(engine.eval("{#blank}", String.class)).thenReturn(Maybe.just("  "));
            when(engine.eval("{#missing}", String.class)).thenReturn(Maybe.empty());

            assertThat(
                TemplatedValues.of(List.of("{#padded}", "{#blank}", "{#missing}"), ANY)
                    .resolve(() -> engine)
                    .blockingGet()
            ).containsExactly("acme");
        }

        @Test
        void should_drop_resolved_values_the_filter_rejects_but_keep_static_ones() {
            TemplateEngine engine = mock(TemplateEngine.class);
            when(engine.eval("{#rejected}", String.class)).thenReturn(Maybe.just("rejected"));
            when(engine.eval("{#accepted}", String.class)).thenReturn(Maybe.just("accepted"));

            List<String> resolved = TemplatedValues.of(List.of("static-rejected", "{#rejected}", "{#accepted}"), value ->
                value.startsWith("accepted")
            )
                .resolve(() -> engine)
                .blockingGet();

            assertThat(resolved).containsExactly("static-rejected", "accepted");
        }

        @Test
        void should_drop_only_the_entry_that_fails_to_evaluate() {
            TemplateEngine engine = mock(TemplateEngine.class);
            when(engine.eval("{#evaluation}", String.class)).thenReturn(Maybe.error(new ExpressionEvaluationException("{#evaluation}")));
            when(engine.eval("{#parse}", String.class)).thenReturn(Maybe.error(new ParseException(0, "unparseable")));
            when(engine.eval("{#thrown}", String.class)).thenThrow(new ExpressionEvaluationException("{#thrown}"));
            when(engine.eval("{#ok}", String.class)).thenReturn(Maybe.just("ok"));

            assertThat(
                TemplatedValues.of(List.of("{#evaluation}", "{#parse}", "{#thrown}", "{#ok}"), ANY)
                    .resolve(() -> engine)
                    .blockingGet()
            ).containsExactly("ok");
        }

        @Test
        void should_resolve_to_nothing_when_every_entry_fails() {
            TemplateEngine engine = mock(TemplateEngine.class);
            when(engine.eval("{#a}", String.class)).thenReturn(Maybe.error(new ExpressionEvaluationException("{#a}")));

            assertThat(
                TemplatedValues.of(List.of("{#a}"), ANY)
                    .resolve(() -> engine)
                    .blockingGet()
            ).isEmpty();
        }

        @Test
        void should_resolve_once_per_execution_context() {
            TemplateEngine engine = mock(TemplateEngine.class);
            when(engine.eval("{#tenant}", String.class)).thenReturn(Maybe.just("acme"));
            HttpPlainExecutionContext ctx = contextWithInternalAttributes(engine);
            TemplatedValues values = TemplatedValues.of(List.of("{#tenant}"), ANY);

            assertThat(values.resolve(ctx).blockingGet()).containsExactly("acme");
            assertThat(values.resolve(ctx).blockingGet()).containsExactly("acme");

            verify(engine, times(1)).eval("{#tenant}", String.class);
        }

        @Test
        void should_memoize_an_empty_resolution_too() {
            TemplateEngine engine = mock(TemplateEngine.class);
            when(engine.eval("{#tenant}", String.class)).thenReturn(Maybe.empty());
            HttpPlainExecutionContext ctx = contextWithInternalAttributes(engine);
            TemplatedValues values = TemplatedValues.of(List.of("{#tenant}"), ANY);

            assertThat(values.resolve(ctx).blockingGet()).isEmpty();
            assertThat(values.resolve(ctx).blockingGet()).isEmpty();

            verify(engine, times(1)).eval("{#tenant}", String.class);
        }

        @Test
        void should_not_share_the_resolution_between_two_lists_on_the_same_request() {
            TemplateEngine engine = mock(TemplateEngine.class);
            when(engine.eval("{#a}", String.class)).thenReturn(Maybe.just("a"));
            when(engine.eval("{#b}", String.class)).thenReturn(Maybe.just("b"));
            HttpPlainExecutionContext ctx = contextWithInternalAttributes(engine);

            assertThat(TemplatedValues.of(List.of("{#a}"), ANY).resolve(ctx).blockingGet()).containsExactly("a");
            assertThat(TemplatedValues.of(List.of("{#b}"), ANY).resolve(ctx).blockingGet()).containsExactly("b");
        }
    }

    /**
     * The expressions the documentation recommends, run on the real template engine: {@code #request.host} carries the port.
     */
    @Nested
    class DocumentedExpressions {

        @ParameterizedTest
        @CsvSource(
            delimiter = '|',
            quoteCharacter = '"',
            value = {
                "https://idp.example.com/realms/{#request.host.split('[.:]')[0]}|tenant-a.mcp.example.com:8082|https://idp.example.com/realms/tenant-a",
                "https://idp.example.com/realms/{#request.host.split('[.:]')[0]}|tenant-a.mcp.example.com|https://idp.example.com/realms/tenant-a",
                "https://{#request.host.split(':')[0]}/mcp|tenant-a.mcp.example.com:8082|https://tenant-a.mcp.example.com/mcp",
                "{#request.host}|tenant-a.mcp.example.com:8082|tenant-a.mcp.example.com:8082",
                "https://idp.example.com/realms/{#request.host.toLowerCase().split('[.:]')[0]}|Tenant-A.MCP.example.com:8082|https://idp.example.com/realms/tenant-a",
                "{#request.host.matches('[a-z0-9-]+[.]mcp[.]example[.]com(:[0-9]+)?')?'https://idp.example.com/realms/'+#request.host.split('[.:]')[0]:null}|tenant-a.mcp.example.com:8082|https://idp.example.com/realms/tenant-a",
            }
        )
        void should_resolve_the_documented_expressions(String expression, String host, String expected) {
            assertThat(resolveAgainstHost(expression, host)).containsExactly(expected);
        }

        @ParameterizedTest
        @CsvSource(
            delimiter = '|',
            quoteCharacter = '"',
            value = { "evil.example.com:8082", "tenant-a.mcp.example.com.evil.example:443", "a/b.mcp.example.com" }
        )
        void should_resolve_nothing_when_the_host_does_not_match_the_guard(String host) {
            String expression =
                "{#request.host.matches('[a-z0-9-]+[.]mcp[.]example[.]com(:[0-9]+)?')?'https://idp.example.com/realms/'+#request.host.split('[.:]')[0]:null}";

            assertThat(resolveAgainstHost(expression, host)).isEmpty();
        }

        @Test
        void should_drop_an_expression_that_does_not_parse() {
            assertThat(resolveAgainstHost("https://idp.example.com/{#request.host.split(}", "tenant-a.mcp.example.com")).isEmpty();
        }

        @Test
        void should_drop_an_expression_that_fails_to_evaluate() {
            assertThat(
                resolveAgainstHost("https://idp.example.com/{#request.host.split('[.:]')[7]}", "tenant-a.mcp.example.com")
            ).isEmpty();
        }

        private List<String> resolveAgainstHost(String expression, String host) {
            HttpPlainRequest request = mock(HttpPlainRequest.class);
            lenient().when(request.host()).thenReturn(host);
            TemplateEngine engine = spy(TemplateEngine.templateEngine());
            engine.getTemplateContext().setVariable("request", new EvaluableRequest(request));

            List<String> resolved = TemplatedValues.of(List.of(expression), ANY)
                .resolve(() -> engine)
                .blockingGet();

            verify(engine, never()).getValue(anyString(), any());
            verify(engine, never()).evalNow(anyString(), any());
            return resolved;
        }
    }

    static HttpPlainExecutionContext contextWithInternalAttributes(TemplateEngine engine) {
        HttpPlainExecutionContext ctx = mock(HttpPlainExecutionContext.class);
        Map<String, Object> attributes = new HashMap<>();
        lenient().when(ctx.getTemplateEngine()).thenReturn(engine);
        lenient()
            .when(ctx.getInternalAttribute(anyString()))
            .thenAnswer(invocation -> attributes.get(invocation.<String>getArgument(0)));
        lenient()
            .doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1)))
            .when(ctx)
            .putInternalAttribute(anyString(), any());
        lenient()
            .doAnswer(invocation -> attributes.put(invocation.getArgument(0), invocation.getArgument(1)))
            .when(ctx)
            .setInternalAttribute(anyString(), any());
        return ctx;
    }
}
