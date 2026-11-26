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

import java.net.URI;
import java.net.URISyntaxException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Writes a url in logs and error messages without the parts that may carry credentials.
 *
 * @author GraviteeSource Team
 */
public final class UrlRedactor {

    /**
     * Written in place of a url that cannot be parsed.
     */
    public static final String UNPARSABLE_URL = "<unparsable url>";

    private static final Pattern URL_IN_TEXT = Pattern.compile("[A-Za-z][A-Za-z0-9+.-]*+://\\S++");
    private static final Pattern QUERY_IN_TEXT = Pattern.compile("\\?\\S*+");

    private UrlRedactor() {}

    /**
     * The url without its user info, query and fragment.
     */
    public static String redact(String url) {
        if (url == null) {
            return UNPARSABLE_URL;
        }
        try {
            final URI uri = new URI(url);
            final String authority = uri.getRawAuthority();
            if (uri.getScheme() == null || authority == null) {
                return UNPARSABLE_URL;
            }
            return uri.getScheme() + "://" + authority.substring(authority.lastIndexOf('@') + 1) + uri.getRawPath();
        } catch (URISyntaxException e) {
            return UNPARSABLE_URL;
        }
    }

    /**
     * The text with each url in it redacted, and any query string left in it, such as a request line's, removed.
     */
    public static String redactText(String text) {
        if (text == null) {
            return null;
        }
        final String withRedactedUrls = URL_IN_TEXT.matcher(text).replaceAll(url -> Matcher.quoteReplacement(redact(url.group())));
        return QUERY_IN_TEXT.matcher(withRedactedUrls).replaceAll("");
    }
}
