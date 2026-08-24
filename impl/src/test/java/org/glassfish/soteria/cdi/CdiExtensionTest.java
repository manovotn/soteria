/*
 * Copyright (c) 2026 Contributors to the Eclipse Foundation.
 * Copyright (c) 2015, 2026 Oracle and/or its affiliates and others.
 * All rights reserved.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License v. 2.0, which is available at
 * http://www.eclipse.org/legal/epl-2.0.
 *
 * This Source Code may also be made available under the following Secondary
 * Licenses when the conditions for such availability set forth in the
 * Eclipse Public License v. 2.0 are satisfied: GNU General Public License,
 * version 2 with the GNU Classpath Exception, which is available at
 * https://www.gnu.org/software/classpath/license.html.
 *
 * SPDX-License-Identifier: EPL-2.0 OR GPL-2.0 WITH Classpath-exception-2.0
 */
package org.glassfish.soteria.cdi;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import jakarta.enterprise.inject.spi.AfterBeanDiscovery;
import jakarta.enterprise.inject.spi.Bean;
import jakarta.enterprise.inject.spi.BeanManager;
import jakarta.enterprise.inject.spi.PassivationCapable;
import jakarta.security.enterprise.authentication.mechanism.http.HttpAuthenticationMechanism;
import jakarta.security.enterprise.authentication.mechanism.http.HttpAuthenticationMechanismHandler;
import jakarta.security.enterprise.authentication.mechanism.http.OpenIdAuthenticationMechanismDefinition;
import jakarta.security.enterprise.identitystore.IdentityStoreHandler;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.glassfish.soteria.SoteriaServiceProviders;
import org.glassfish.soteria.cdi.spi.BeanDecorator;
import org.glassfish.soteria.cdi.spi.WebXmlLoginConfig;
import org.glassfish.soteria.cdi.spi.impl.DefaultWebXmlLoginConfig;
import org.junit.Test;

public class CdiExtensionTest {

    // Representative bean classes standing in for application classes of three separate web modules.
    static final class ModuleAMechanism {
    }

    static final class ModuleBMechanism {
    }

    static final class ModuleCPlainBean {
    }

    /**
     * With two security modules and one non-security module, {@code afterBean} must:
     * register one {@link IdentityStoreHandler} and one {@link HttpAuthenticationMechanismHandler} per security module,
     * each routed (via {@code getBeanClass}) into its own module and carrying a distinct producer id; register no
     * handler for the non-security module; and register exactly one global null {@link OpenIdAuthenticationMechanismDefinition}.
     */
    @Test
    public void shouldIsolateHandlersPerSecurityModule() throws Exception {
        CdiExtension extension = new CdiExtension();
        List<Bean<?>> addedBeans = new ArrayList<>();

        BeanDecorator beanDecorator = new BeanDecorator() {
            @Override
            public <T> Bean<T> decorateBean(Bean<T> decorableBean, Class<T> type, BeanManager beanManager) {
                return decorableBean;
            }
        };

        Map<Class<?>, Object> originalProviders = new HashMap<>(getServiceProviders());
        try {
            Map<Class<?>, Object> serviceProviders = getServiceProviders();
            serviceProviders.clear();
            serviceProviders.put(BeanDecorator.class, beanDecorator);
            serviceProviders.put(WebXmlLoginConfig.class, new DefaultWebXmlLoginConfig());

            // Two security modules (each with a mechanism) and one non-security module - each under its own class loader.
            seedModule(extension, ModuleAMechanism.class, true, newLoader());
            seedModule(extension, ModuleBMechanism.class, true, newLoader());
            seedModule(extension, ModuleCPlainBean.class, false, newLoader());

            extension.afterBean(recordingAfterBeanDiscovery(addedBeans), null);
        } finally {
            Map<Class<?>, Object> serviceProviders = getServiceProviders();
            serviceProviders.clear();
            serviceProviders.putAll(originalProviders);
        }

        List<Bean<?>> identityStoreHandlers = beansByType(addedBeans, IdentityStoreHandler.class);
        List<Bean<?>> mechanismHandlers = beansByType(addedBeans, HttpAuthenticationMechanismHandler.class);

        // One handler pair per security module (A and B), none for the non-security module (C).
        assertEquals("one IdentityStoreHandler per security module", 2, identityStoreHandlers.size());
        assertEquals("one HttpAuthenticationMechanismHandler per security module", 2, mechanismHandlers.size());

        // Handlers are routed into their own module (getBeanClass) - A and B, never C.
        assertEquals(java.util.Set.of(ModuleAMechanism.class, ModuleBMechanism.class),
                identityStoreHandlers.stream().map(Bean::getBeanClass).collect(Collectors.toSet()));
        assertEquals(java.util.Set.of(ModuleAMechanism.class, ModuleBMechanism.class),
                mechanismHandlers.stream().map(Bean::getBeanClass).collect(Collectors.toSet()));
        assertFalse("non-security module must get no handler",
                addedBeans.stream().anyMatch(bean -> bean.getBeanClass() == ModuleCPlainBean.class));

        // Per-module ids are distinct (this is what .addToId(owningClass) guarantees; the type name alone would not).
        assertNotEquals("handlers of the same type in different modules must have distinct ids",
                id(identityStoreHandlers.get(0)), id(identityStoreHandlers.get(1)));

        // Exactly one global null OpenID definition (no OpenID configured).
        assertEquals("exactly one global null OpenId definition", 1,
                beansByType(addedBeans, OpenIdAuthenticationMechanismDefinition.class).size());

        // 2 seeded mechanisms + 2 handler pairs + 1 null OpenId definition.
        assertEquals(7, addedBeans.size());
    }

    /** Seeds one module's {@code ModuleState} with the given representative class, optionally as a security module. */
    @SuppressWarnings("unchecked")
    private static void seedModule(CdiExtension extension, Class<?> representative, boolean security, ClassLoader key)
            throws Exception {
        Class<?> moduleStateClass = Class.forName("org.glassfish.soteria.cdi.CdiExtension$ModuleState");
        Constructor<?> ctor = moduleStateClass.getDeclaredConstructor();
        ctor.setAccessible(true);
        Object moduleState = ctor.newInstance();

        setField(moduleState, "representativeBeanClass", representative);
        setField(moduleState, "applicationModule", true);

        if (security) {
            List<Bean<HttpAuthenticationMechanism>> mechanisms =
                (List<Bean<HttpAuthenticationMechanism>>) getField(moduleState, "authenticationMechanismBeans");
            mechanisms.add(new CdiProducer<HttpAuthenticationMechanism>()
                    .beanClass(representative)
                    .types(HttpAuthenticationMechanism.class)
                    .addToId("mechanism-" + representative.getSimpleName()));
        }

        moduleStates(extension).put(key, moduleState);
    }

    private static ClassLoader newLoader() {
        return new URLClassLoader(new URL[0], CdiExtensionTest.class.getClassLoader());
    }

    private static AfterBeanDiscovery recordingAfterBeanDiscovery(List<Bean<?>> sink) {
        return (AfterBeanDiscovery) Proxy.newProxyInstance(
            AfterBeanDiscovery.class.getClassLoader(),
            new Class<?>[] {AfterBeanDiscovery.class},
            (proxy, method, args) -> {
                if ("addBean".equals(method.getName()) && args != null && args.length == 1 && args[0] instanceof Bean) {
                    sink.add((Bean<?>) args[0]);
                    return null;
                }
                throw new AssertionError("Unexpected AfterBeanDiscovery method: " + method);
            });
    }

    @SuppressWarnings("unchecked")
    private static Map<ClassLoader, Object> moduleStates(CdiExtension extension) throws Exception {
        Field field = CdiExtension.class.getDeclaredField("moduleStates");
        field.setAccessible(true);
        return (Map<ClassLoader, Object>) field.get(extension);
    }

    @SuppressWarnings("unchecked")
    private static Map<Class<?>, Object> getServiceProviders() throws Exception {
        Field field = SoteriaServiceProviders.class.getDeclaredField("SERVICE_PROVIDERS");
        field.setAccessible(true);
        return (Map<Class<?>, Object>) field.get(null);
    }

    private static void setField(Object target, String fieldName, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static Object getField(Object target, String fieldName) throws Exception {
        Field field = target.getClass().getDeclaredField(fieldName);
        field.setAccessible(true);
        return field.get(target);
    }

    private static List<Bean<?>> beansByType(List<Bean<?>> beans, Class<?> type) {
        return beans.stream().filter(bean -> bean.getTypes().contains(type)).collect(Collectors.toList());
    }

    private static String id(Bean<?> bean) {
        return ((PassivationCapable) bean).getId();
    }
}
