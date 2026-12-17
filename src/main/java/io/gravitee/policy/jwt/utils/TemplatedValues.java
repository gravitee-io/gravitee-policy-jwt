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

import io.gravitee.el.TemplateEngine;
import io.gravitee.gateway.reactive.api.context.base.BaseExecutionContext;
import io.reactivex.rxjava3.core.Flowable;
import io.reactivex.rxjava3.core.Maybe;
import io.reactivex.rxjava3.core.Single;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Predicate;
import java.util.function.Supplier;
import lombok.CustomLog;

/**
 * A configured list of values whose entries may hold Gravitee EL expressions, resolved for each request.
 * <p>
 * A list without any expression is the fast path: its entries are stripped of surrounding whitespace, blank ones are dropped, and
 * the result is computed once and returned as is - the template engine is never reached, nothing is validated or deduplicated.
 * <p>
 * A list with at least one expression ({@value #EXPRESSION_MARKER}) is resolved on each request, in configuration order:
 * <ul>
 *     <li>each expression is evaluated with the template engine's cached, asynchronous {@link TemplateEngine#eval(String, Class)};</li>
 *     <li>an expression that fails to parse or evaluate is dropped on its own, the other entries still resolve;</li>
 *     <li>each value an expression produces is stripped, and dropped when it is blank or the acceptance check refuses it;</li>
 *     <li>static entries are kept as they are on the fast path, without the acceptance check;</li>
 *     <li>duplicates are dropped across the whole list, static entries included, keeping the first occurrence.</li>
 * </ul>
 * The resolution of a request is kept in an internal attribute of its context, so every check of the request reads the same list
 * for one evaluation. It can be empty: callers decide whether a list is configured from {@link #isEmpty()}, never from what it
 * resolves to, so that a list that resolves to nothing restricts to nothing instead of lifting the restriction.
 */
@CustomLog
public final class TemplatedValues {

    static final String EXPRESSION_MARKER = "{#";

    private static final String ATTR_INTERNAL_PREFIX = "jwt.resolved-values.";
    private static final AtomicLong SEQUENCE = new AtomicLong();

    private final List<String> entries;
    private final boolean templated;
    private final Predicate<String> acceptResolvedValue;
    private final String resolutionAttribute;

    private TemplatedValues(List<String> entries, Predicate<String> acceptResolvedValue) {
        this.entries = entries;
        this.templated = entries.stream().anyMatch(TemplatedValues::isExpression);
        this.acceptResolvedValue = acceptResolvedValue;
        this.resolutionAttribute = ATTR_INTERNAL_PREFIX + SEQUENCE.incrementAndGet();
    }

    /**
     * @param configured the configured entries, possibly {@code null} or holding {@code null} entries
     * @param acceptResolvedValue the check a value produced by an expression must pass to be kept; static entries are not checked
     */
    public static TemplatedValues of(List<String> configured, Predicate<String> acceptResolvedValue) {
        List<String> entries = configured == null
            ? List.of()
            : configured
                .stream()
                .filter(Objects::nonNull)
                .map(String::strip)
                .filter(entry -> !entry.isEmpty())
                .toList();
        return new TemplatedValues(entries, acceptResolvedValue);
    }

    /**
     * @return {@code true} when no non-blank entry is configured; expressions count as configured, whatever they resolve to
     */
    public boolean isEmpty() {
        return entries.isEmpty();
    }

    /**
     * @return {@code true} when at least one entry holds an expression
     */
    boolean isTemplated() {
        return templated;
    }

    /**
     * Resolves the list for the request of this context, once: later calls on the same context read the first resolution.
     */
    public Single<List<String>> resolve(BaseExecutionContext ctx) {
        if (!templated) {
            return Single.just(entries);
        }
        return Single.defer(() -> {
            List<String> resolved = ctx.getInternalAttribute(resolutionAttribute);
            if (resolved != null) {
                return Single.just(resolved);
            }
            return evaluate(ctx.getTemplateEngine()).doOnSuccess(values -> ctx.putInternalAttribute(resolutionAttribute, values));
        });
    }

    /**
     * Resolves the list with the given template engine, which is only requested when the list holds an expression.
     */
    public Single<List<String>> resolve(Supplier<TemplateEngine> templateEngine) {
        if (!templated) {
            return Single.just(entries);
        }
        return Single.defer(() -> evaluate(templateEngine.get()));
    }

    private Single<List<String>> evaluate(TemplateEngine templateEngine) {
        return Flowable.range(0, entries.size())
            .concatMapMaybe(index -> resolveEntry(templateEngine, index))
            .collect(LinkedHashSet<String>::new, LinkedHashSet::add)
            .map(List::copyOf);
    }

    private Maybe<String> resolveEntry(TemplateEngine templateEngine, int index) {
        String entry = entries.get(index);
        if (!isExpression(entry)) {
            return Maybe.just(entry);
        }
        return Maybe.defer(() -> templateEngine.eval(entry, String.class))
            .onErrorResumeNext(error -> {
                // The cause is not logged: its message can echo request data, and a client can make this happen on every request.
                log.debug("Ignoring entry #{}: expression evaluation failed ({}): {}", index, error.getClass().getSimpleName(), entry);
                return Maybe.empty();
            })
            .map(String::strip)
            .filter(value -> {
                if (value.isEmpty()) {
                    log.debug("Ignoring entry #{}: expression resolved to a blank value: {}", index, entry);
                    return false;
                }
                if (!acceptResolvedValue.test(value)) {
                    log.debug("Ignoring entry #{}: expression resolved to a value that is not accepted: {}", index, entry);
                    return false;
                }
                return true;
            });
    }

    private static boolean isExpression(String entry) {
        return entry.contains(EXPRESSION_MARKER);
    }
}
