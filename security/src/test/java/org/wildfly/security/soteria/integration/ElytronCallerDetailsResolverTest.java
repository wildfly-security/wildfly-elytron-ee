/*
 * Copyright 2026 Red Hat, Inc.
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

package org.wildfly.security.soteria.integration;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.security.Principal;
import java.util.Collections;

import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import org.wildfly.security.auth.principal.AnonymousPrincipal;
import org.wildfly.security.auth.principal.NamePrincipal;
import org.wildfly.security.auth.server.SecurityDomain;

/**
 * Tests for {@link ElytronCallerDetailsResolver}.
 */
public class ElytronCallerDetailsResolverTest {

    private static final NamePrincipal CALLER = new NamePrincipal("alice");

    private static SecurityDomain securityDomain;

    private final ElytronCallerDetailsResolver resolver = new ElytronCallerDetailsResolver();

    @BeforeClass
    public static void registerSecurityDomain() {
        securityDomain = SecurityDomain.builder().build();
        securityDomain.registerWithClassLoader(Thread.currentThread().getContextClassLoader());
    }

    @AfterClass
    public static void unregisterSecurityDomain() {
        SecurityDomain.unregisterClassLoader(Thread.currentThread().getContextClassLoader());
    }

    @Test
    public void callerPrincipalIsNullWhenNotAuthenticated() {
        assertNull(resolver.getCallerPrincipal());
    }

    @Test
    public void principalsByTypeAreEmptyWhenNotAuthenticated() {
        assertEquals(Collections.emptySet(), resolver.getPrincipalsByType(Principal.class));
        assertEquals(Collections.emptySet(), resolver.getPrincipalsByType(AnonymousPrincipal.class));
    }

    @Test
    public void callerPrincipalIsThatOfTheAuthenticatedCaller() {
        securityDomain.createAdHocIdentity(CALLER).runAs(() -> {
            assertEquals(CALLER, resolver.getCallerPrincipal());
            assertEquals(Collections.singleton(CALLER), resolver.getPrincipalsByType(Principal.class));
        });
    }

}
